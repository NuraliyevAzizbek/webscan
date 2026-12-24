import re
import socket
import ssl

from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from time import monotonic
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    rsa,
    ec,
    dsa,
    ed25519,
    ed448
)
from cryptography.x509.oid import ExtendedKeyUsageOID

from webscan.core.http_client import DeadlineExceeded
from webscan.core.models import (
    Finding,
    Severity,
    Status,
    Confidence
)


REFERENCE = (
    "https://cheatsheetseries.owasp.org/"
    "cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"
)


@dataclass
class TLSConnectionInfo:
    certificate: bytes
    protocol: str
    cipher: str
    cipher_bits: int


class TLSSecurityScanner:

    def __init__(
        self,
        timeout: float = 10.0,
        expiry_warning_days: int = 30,
        *,
        deadline_at: float | None = None
    ):
        self.timeout = timeout
        self.expiry_warning_days = expiry_warning_days
        self.deadline_at = deadline_at

    def _finding(
        self,
        target: str,
        check_id: str,
        title: str,
        status: Status,
        severity: Severity,
        evidence: str,
        recommendation: str,
        confidence: Confidence = Confidence.HIGH
    ) -> Finding:

        return Finding(
            module="SSL/TLS Security",
            title=title,
            check_id=check_id,
            target=target,
            status=status,
            severity=severity,
            description=title,
            evidence=evidence,
            recommendation=recommendation,
            confidence=confidence,
            reference=REFERENCE
        )

    def _phase_timeout(self) -> float:
        if self.deadline_at is None:
            return self.timeout
        remaining = self.deadline_at - monotonic()
        if remaining <= 0:
            raise DeadlineExceeded("Assessment deadline exhausted.")
        return min(self.timeout, remaining)

    def _connect(
        self,
        host: str,
        port: int,
        verify: bool = True
    ) -> TLSConnectionInfo:

        self._phase_timeout()
        context = ssl.create_default_context()
        context.hostname_checks_common_name = False

        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

        with socket.create_connection(
            (host, port),
            timeout=self._phase_timeout()
        ) as connection:
            if self.deadline_at is not None:
                # The wrapped socket inherits this independent handshake budget.
                connection.settimeout(self._phase_timeout())

            with context.wrap_socket(
                connection,
                server_hostname=host
            ) as tls_socket:

                self._phase_timeout()
                certificate = tls_socket.getpeercert(
                    binary_form=True
                )

                if not certificate:
                    raise ssl.SSLError(
                        "Peer certificate unavailable."
                    )

                cipher = tls_socket.cipher()

                return TLSConnectionInfo(
                    certificate=certificate,
                    protocol=tls_socket.version() or "Unknown",
                    cipher=cipher[0] if cipher else "Unknown",
                    cipher_bits=cipher[2] if cipher else 0
                )

    def check_expiration(
        self,
        target: str,
        certificate: x509.Certificate,
        now: datetime | None = None
    ) -> Finding:

        now = now or datetime.now(timezone.utc)

        valid_from = certificate.not_valid_before_utc
        valid_until = certificate.not_valid_after_utc

        remaining = valid_until - now
        days = remaining.total_seconds() / 86400

        evidence = (
            f"Valid from: {valid_from.isoformat()}; "
            f"Valid until: {valid_until.isoformat()}; "
            f"Remaining: {days:.1f} days"
        )

        if now < valid_from:
            status = Status.WARNING
            severity = Severity.HIGH
            recommendation = (
                "Check certificate validity dates "
                "and system time."
            )

        elif now >= valid_until:
            status = Status.WARNING
            severity = Severity.HIGH
            recommendation = (
                "Renew the expired certificate immediately."
            )

        elif days <= self.expiry_warning_days:
            status = Status.WARNING
            severity = Severity.LOW
            recommendation = (
                "Renew the certificate before expiration."
            )

        else:
            status = Status.PASS
            severity = Severity.INFO
            recommendation = (
                "Maintain automatic certificate renewal."
            )

        return self._finding(
            target,
            "TLS-003",
            "Certificate Expiration",
            status,
            severity,
            evidence,
            recommendation
        )

    def check_identity(
        self,
        target: str,
        certificate: x509.Certificate
    ) -> Finding:

        subject = certificate.subject.rfc4514_string()
        issuer = certificate.issuer.rfc4514_string()
        fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        evidence = [f"Subject: {subject}", f"Issuer: {issuer}", f"SHA-256: {fingerprint}"]
        concerns = []
        try:
            ip_address(urlsplit(target).hostname or "")
            expected_name = x509.IPAddress
        except ValueError:
            expected_name = x509.DNSName
        try:
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            count = len(san.get_values_for_type(expected_name))
        except x509.ExtensionNotFound:
            count = 0
        evidence.append(f"{expected_name.__name__} SAN entries: {count}")
        if not count:
            concerns.append("The certificate lacks a SAN entry of the expected name type.")
        try:
            eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            eku = None
        server_usages = {ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE}
        if eku is not None and not server_usages.intersection(eku):
            concerns.append("Extended Key Usage does not include server authentication.")

        return self._finding(
            target,
            "TLS-004",
            "Certificate Identity",
            Status.WARNING if concerns else Status.OBSERVED,
            Severity.LOW if concerns else Severity.INFO,
            ". ".join(evidence + concerns),
            "Use a leaf certificate with the expected SAN type and server authentication usage."
        )

    def check_self_signed(
        self,
        target: str,
        certificate: x509.Certificate,
        *,
        trusted: bool = False,
    ) -> Finding:

        self_signed = False

        if certificate.subject == certificate.issuer:

            try:
                certificate.verify_directly_issued_by(
                    certificate
                )
                self_signed = True

            except (InvalidSignature, ValueError, TypeError):
                pass

            except UnsupportedAlgorithm:
                return self._finding(
                    target,
                    "TLS-005",
                    "Self-Signed Certificate",
                    Status.SKIPPED,
                    Severity.INFO,
                    "Self-signature could not be evaluated.",
                    "Review certificate signature manually."
                )

        return self._finding(
            target,
            "TLS-005",
            "Self-Signed Certificate",
            (Status.OBSERVED if trusted else Status.WARNING) if self_signed else Status.PASS,
            Severity.INFO,
            (
                "Certificate is self-signed."
                if self_signed else
                "Certificate was not identified as self-signed."
            ),
            "Use a trusted CA for public services. "
            "Private environments may use custom trust."
        )

    def check_public_key(
        self,
        target: str,
        certificate: x509.Certificate
    ) -> Finding:

        key = certificate.public_key()

        weak = False

        if isinstance(key, rsa.RSAPublicKey):
            evidence = f"RSA {key.key_size} bits"
            weak = key.key_size < 2048

        elif isinstance(key, ec.EllipticCurvePublicKey):
            evidence = (
                f"EC {key.curve.name}, "
                f"{key.key_size} bits"
            )
            weak = key.key_size < 256

        elif isinstance(key, dsa.DSAPublicKey):
            evidence = f"DSA {key.key_size} bits"
            weak = True

        elif isinstance(key, ed25519.Ed25519PublicKey):
            evidence = "Ed25519"

        elif isinstance(key, ed448.Ed448PublicKey):
            evidence = "Ed448"

        else:
            return self._finding(
                target,
                "TLS-006",
                "Certificate Public Key",
                Status.SKIPPED,
                Severity.INFO,
                "Unrecognized public key algorithm.",
                "Review algorithm security manually."
            )

        return self._finding(
            target,
            "TLS-006",
            "Certificate Public Key",
            Status.WARNING if weak else Status.PASS,
            Severity.MEDIUM if weak else Severity.INFO,
            evidence,
            "Use RSA 2048 bits or stronger, "
            "or an appropriate modern EC algorithm."
        )

    def check_signature(
        self,
        target: str,
        certificate: x509.Certificate
    ) -> Finding:

        algorithm = certificate.signature_hash_algorithm

        if algorithm is None:

            name = (
                certificate.signature_algorithm_oid
                .dotted_string
            )

            if name in {"1.3.101.112", "1.3.101.113"}:
                status = Status.PASS
            else:
                status = Status.SKIPPED

            return self._finding(
                target,
                "TLS-007",
                "Certificate Signature Algorithm",
                status,
                Severity.INFO,
                f"Signature algorithm OID: {name}",
                "Use a modern signature algorithm."
            )

        name = algorithm.name.lower()

        weak = name in {
            "md5",
            "sha1",
            "md2",
            "md4"
        }

        return self._finding(
            target,
            "TLS-007",
            "Certificate Signature Algorithm",
            Status.WARNING if weak else Status.PASS,
            Severity.MEDIUM if weak else Severity.INFO,
            f"Signature hash: {name}",
            "Use SHA-256 or stronger, "
            "or an appropriate modern signature algorithm."
        )

    def check_protocol(
        self,
        target: str,
        protocol: str
    ) -> Finding:

        modern = protocol in {
            "TLSv1.2",
            "TLSv1.3"
        }

        legacy = protocol in {
            "SSLv2",
            "SSLv3",
            "TLSv1",
            "TLSv1.1"
        }

        if modern:
            status = Status.PASS
            severity = Severity.INFO

        elif legacy:
            status = Status.WARNING
            severity = Severity.HIGH

        else:
            status = Status.SKIPPED
            severity = Severity.INFO

        return self._finding(
            target,
            "TLS-008",
            "Negotiated TLS Protocol",
            status,
            severity,
            f"Negotiated protocol: {protocol}",
            "Use TLS 1.2 or TLS 1.3. "
            "Disable obsolete protocols."
        )

    def check_cipher(
        self,
        target: str,
        cipher: str,
        bits: int
    ) -> Finding:

        name = cipher.upper()

        weak_patterns = (
            "RC4",
            "3DES",
            "DES-CBC",
            "NULL",
            "EXPORT",
            "MD5"
        )

        weak = (
            0 < bits < 128
            or any(
                pattern in name
                for pattern in weak_patterns
            )
        )

        if cipher == "Unknown" or bits == 0:
            status = Status.SKIPPED
            severity = Severity.INFO

        elif weak:
            status = Status.WARNING
            severity = Severity.HIGH

        elif "CBC" in name or re.search(r"(?:^|-)AES(?:128|256)-SHA(?:256|384)?$", name):
            status = Status.OBSERVED
            severity = Severity.INFO

        else:
            status = Status.PASS
            severity = Severity.INFO

        return self._finding(
            target,
            "TLS-009",
            "Negotiated Cipher Suite",
            status,
            severity,
            f"Cipher: {cipher}; Secret bits: {bits}",
            "Prefer modern AEAD cipher suites "
            "such as AES-GCM or ChaCha20-Poly1305."
        )

    def scan(self, target: str) -> list[Finding]:

        findings = []
        parsed = urlsplit(target)
        trusted = False

        if parsed.scheme != "https":

            return [
                self._finding(
                    target,
                    "TLS-001",
                    "HTTPS Transport",
                    Status.WARNING,
                    Severity.LOW,
                    "Target URL uses HTTP.",
                    "Use HTTPS for sensitive traffic."
                )
            ]

        host = parsed.hostname
        port = parsed.port or 443

        if not host:
            raise ValueError("Invalid TLS target.")

        findings.append(
            self._finding(
                target,
                "TLS-001",
                "HTTPS Transport",
                Status.OBSERVED,
                Severity.INFO,
                "Target URL requested HTTPS.",
                "Maintain HTTPS transport."
            )
        )

        try:

            info = self._connect(
                host,
                port,
                verify=True
            )
            trusted = True
            findings[0].status = Status.PASS
            findings[0].evidence = "Verified TLS connection established."

            findings.append(
                self._finding(
                    target,
                    "TLS-002",
                    "Certificate Trust",
                    Status.PASS,
                    Severity.INFO,
                    "Certificate trust and hostname "
                    "verification succeeded.",
                    "Maintain a valid trusted certificate."
                )
            )

        except ssl.SSLCertVerificationError as error:

            findings.append(
                self._finding(
                    target,
                    "TLS-002",
                    "Certificate Trust",
                    Status.WARNING,
                    Severity.HIGH,
                    f"Verification failed: "
                    f"{error.verify_message}",
                    "Correct certificate trust, hostname "
                    "or validity problems."
                )
            )

            # Diagnostic connection only.
            # No HTTP request or credentials are sent.

            try:
                info = self._connect(
                    host,
                    port,
                    verify=False
                )

            except DeadlineExceeded:
                raise
            except (ssl.SSLError, OSError) as error:

                findings.append(
                    self._finding(
                        target,
                        "TLS-ERR",
                        "TLS Diagnostics",
                        Status.ERROR,
                        Severity.INFO,
                        type(error).__name__,
                        "Review TLS connectivity."
                    )
                )

                return findings

        except DeadlineExceeded:
            raise
        except (ssl.SSLError, OSError) as error:

            findings.append(
                self._finding(
                    target,
                    "TLS-002",
                    "TLS Connection",
                    Status.ERROR,
                    Severity.INFO,
                    type(error).__name__,
                    "Check network connectivity and "
                    "server TLS configuration."
                )
            )

            return findings

        try:

            certificate = x509.load_der_x509_certificate(
                info.certificate
            )

        except ValueError:

            findings.append(
                self._finding(
                    target,
                    "TLS-ERR",
                    "Certificate Parsing",
                    Status.ERROR,
                    Severity.INFO,
                    "Certificate could not be parsed.",
                    "Review the server certificate."
                )
            )

            return findings

        findings.extend([
            self.check_expiration(target, certificate),
            self.check_identity(target, certificate),
            self.check_self_signed(target, certificate, trusted=trusted),
            self.check_public_key(target, certificate),
            self.check_signature(target, certificate),
            self.check_protocol(target, info.protocol),
            self.check_cipher(
                target,
                info.cipher,
                info.cipher_bits
            )
        ])

        return findings
