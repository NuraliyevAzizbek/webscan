import json
import ssl
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from test_scan_workflow import FixtureHandler, local_server, runner
from webscan.cli import app


@pytest.mark.parametrize("matches", [True, False])
@pytest.mark.parametrize("isolated", [False, True])
def test_real_https_chain_and_hostname(tmp_path, monkeypatch, matches, isolated):
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WebScan fixture CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])

    def builder(subject, key):
        return (
            x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=90))
        )

    ca = builder(ca_name, ca_key).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
    ca = ca.add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
    ca = ca.add_extension(
        x509.KeyUsage(False, False, False, False, False, True, True, False, False), True,
    ).sign(ca_key, hashes.SHA256())
    san = x509.IPAddress(ip_address("127.0.0.1")) if matches else x509.DNSName("localhost")
    leaf = builder(leaf_name, leaf_key).add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
    leaf = leaf.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
    leaf = leaf.add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), False)
    leaf = leaf.add_extension(x509.SubjectAlternativeName([san]), False)
    leaf = leaf.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
    leaf = leaf.sign(ca_key, hashes.SHA256())
    ca_file, cert_file, key_file = [tmp_path / name for name in ("ca.pem", "leaf.pem", "leaf-key.pem")]
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert_file, key_file)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(ca_file))
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_file))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")

    with local_server(server_context) as origin:
        options = ["--deadline", "5", "--strict-deadline"] if isolated else []
        result = runner.invoke(app, ["scan", f"{origin}/page", "--format", "json", *options])
        assert FixtureHandler.paths == (["/page"] if matches else []), result.output
    assert result.exit_code == (0 if matches else 1), result.output
    report = json.loads(result.stdout)
    findings = {item["check_id"]: item for item in report["findings"]}
    assert findings["TLS-002"]["status"] == ("PASS" if matches else "WARNING")
    assert f"IPAddress SAN entries: {int(matches)}" in findings["TLS-004"]["evidence"]
    assert "SHA-256:" in findings["TLS-004"]["evidence"]
    if matches:
        assert report["http_status"] == 200
        assert findings["TLS-001"]["status"] == "PASS"
        assert report["module_coverage"]["html"].startswith("COMPLETED")
        assert findings["HDR-001"]["status"] == "SKIPPED"
    else:
        assert report["errors"] == ["TLS verification failed."]
        assert findings["TLS-001"]["status"] == "OBSERVED"
        assert report["module_coverage"]["html"].startswith("NOT_TESTED")
