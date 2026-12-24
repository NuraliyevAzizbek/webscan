import ssl

from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from webscan.core.models import Status, Severity

from webscan.modules.tls import (
    TLSSecurityScanner,
    TLSConnectionInfo
)


TARGET = "https://example.com"

NOW = datetime.now(timezone.utc)


@pytest.fixture
def scanner():
    return TLSSecurityScanner()


@pytest.fixture(scope="module")
def private_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )


def make_certificate(
    private_key,
    valid_from_days=-10,
    valid_until_days=90
):
    name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "example.com"
        )
    ])

    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(
            NOW + timedelta(days=valid_from_days)
        )
        .not_valid_after(
            NOW + timedelta(days=valid_until_days)
        )
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("example.com")
            ]),
            critical=False
        )
        .sign(private_key, hashes.SHA256())
    )


@pytest.fixture
def certificate(private_key):
    return make_certificate(private_key)


@pytest.mark.parametrize(
    "start, end, expected",
    [
        (-10, 90, Status.PASS),
        (-10, 5, Status.WARNING),
        (-90, -1, Status.WARNING),
        (5, 90, Status.WARNING)
    ]
)
def test_certificate_expiration(
    scanner,
    private_key,
    start,
    end,
    expected
):
    certificate = make_certificate(
        private_key,
        start,
        end
    )

    result = scanner.check_expiration(
        TARGET,
        certificate,
        now=NOW
    )

    assert result.status == expected


def test_expired_certificate_severity(
    scanner,
    private_key
):
    certificate = make_certificate(
        private_key,
        -90,
        -1
    )

    result = scanner.check_expiration(
        TARGET,
        certificate,
        now=NOW
    )

    assert result.severity == Severity.HIGH


def test_certificate_identity(
    scanner,
    certificate
):
    result = scanner.check_identity(
        TARGET,
        certificate
    )

    assert "example.com" in result.evidence


def test_self_signed(
    scanner,
    certificate
):
    result = scanner.check_self_signed(
        TARGET,
        certificate
    )

    assert result.status == Status.WARNING


def test_rsa_public_key(
    scanner,
    certificate
):
    result = scanner.check_public_key(
        TARGET,
        certificate
    )

    assert result.status == Status.PASS
    assert "2048" in result.evidence


def test_signature_algorithm(
    scanner,
    certificate
):
    result = scanner.check_signature(
        TARGET,
        certificate
    )

    assert result.status == Status.PASS
    assert "sha256" in result.evidence


@pytest.mark.parametrize(
    "protocol, expected",
    [
        ("TLSv1.3", Status.PASS),
        ("TLSv1.2", Status.PASS),
        ("TLSv1.1", Status.WARNING),
        ("TLSv1", Status.WARNING),
        ("SSLv3", Status.WARNING),
        ("Unknown", Status.SKIPPED)
    ]
)
def test_tls_protocol(
    scanner,
    protocol,
    expected
):
    result = scanner.check_protocol(
        TARGET,
        protocol
    )

    assert result.status == expected


@pytest.mark.parametrize(
    "cipher, bits, expected",
    [
        (
            "TLS_AES_256_GCM_SHA384",
            256,
            Status.PASS
        ),
        (
            "TLS_AES_128_GCM_SHA256",
            128,
            Status.PASS
        ),
        (
            "RC4-SHA",
            128,
            Status.WARNING
        ),
        (
            "DES-CBC3-SHA",
            112,
            Status.WARNING
        ),
        (
            "Unknown",
            0,
            Status.SKIPPED
        )
    ]
)
def test_cipher(
    scanner,
    cipher,
    bits,
    expected
):
    result = scanner.check_cipher(
        TARGET,
        cipher,
        bits
    )

    assert result.status == expected


def test_http_target(scanner):
    result = scanner.scan(
        "http://example.com"
    )

    assert len(result) == 1
    assert result[0].status == Status.WARNING


def test_connection_failure(scanner):
    scanner._connect = Mock(
        side_effect=OSError(
            "Connection refused"
        )
    )

    findings = scanner.scan(TARGET)

    assert findings[-1].status == Status.ERROR


def test_complete_tls_scan(
    scanner,
    certificate
):
    scanner._connect = Mock(
        return_value=TLSConnectionInfo(
            certificate=certificate.public_bytes(
                serialization.Encoding.DER
            ),
            protocol="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
            cipher_bits=256
        )
    )

    findings = scanner.scan(TARGET)

    assert len(findings) == 9

    assert len({
        finding.check_id
        for finding in findings
    }) == 9


def test_untrusted_certificate(
    scanner,
    certificate
):
    error = ssl.SSLCertVerificationError(
        "Certificate verification failed"
    )

    error.verify_message = "Self-signed certificate"

    scanner._connect = Mock(
        side_effect=[
            error,
            TLSConnectionInfo(
                certificate=certificate.public_bytes(
                    serialization.Encoding.DER
                ),
                protocol="TLSv1.3",
                cipher="TLS_AES_256_GCM_SHA384",
                cipher_bits=256
            )
        ]
    )

    findings = scanner.scan(TARGET)

    trust = next(
        finding for finding in findings
        if finding.check_id == "TLS-002"
    )

    assert trust.status == Status.WARNING
    assert trust.severity == Severity.HIGH

    assert scanner._connect.call_count == 2

    assert (
        scanner._connect.call_args.kwargs["verify"]
        is False
    )

def test_negotiated_cbc_is_reported_as_an_observation(scanner):
    result = scanner.check_cipher(TARGET, "ECDHE-RSA-AES128-SHA256", 128)
    assert result.status is Status.OBSERVED
    assert result.severity is Severity.INFO


def test_tls_deadline_closes_socket_before_late_handshake(monkeypatch):
    from unittest.mock import Mock

    import pytest

    from webscan.core.http_client import DeadlineExceeded
    from webscan.modules import tls

    context = Mock()
    connection = Mock()
    connection.__enter__ = Mock(return_value=connection)
    connection.__exit__ = Mock(return_value=False)
    connect = Mock(return_value=connection)
    monkeypatch.setattr(tls.ssl, "create_default_context", lambda: context)
    monkeypatch.setattr(tls.socket, "create_connection", connect)
    ticks = iter((0.0, 0.2, 1.01))
    monkeypatch.setattr(tls, "monotonic", lambda: next(ticks))
    scanner = tls.TLSSecurityScanner(timeout=10, deadline_at=1)
    with pytest.raises(DeadlineExceeded):
        scanner.scan("https://example.test")
    connect.assert_called_once_with(("example.test", 443), timeout=0.8)
    connection.__exit__.assert_called_once()
    context.wrap_socket.assert_not_called()
