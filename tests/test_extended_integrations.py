import json
import ssl
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from time import monotonic
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from webscan.cli import app
from webscan.core.models import Status
from webscan.integrations.browser_lab import CaptureMediator, allowed_resource
from webscan.integrations.dependency_audit import inventory_environment, load_pip_audit, load_trivy
from webscan.integrations.sslyze_lab import inventory_tls_lab

ORIGIN = "http://127.0.0.1:8765"


def test_local_inventory_real():
    report = inventory_environment(ORIGIN)
    assert report.findings
    assert all(f.status is Status.OBSERVED for f in report.findings)
    assert report.dataset_complete is False
    assert "No advisory service queried" in " ".join(report.limitations)


def test_pip_audit_and_trivy_redaction(tmp_path):
    path = tmp_path / "audit.json"
    path.write_text(
        json.dumps(
            {
                "dependencies": [
                    {
                        "name": "example-package",
                        "version": "1.2",
                        "vulns": [
                            {"id": "TEST-ADVISORY-1", "fix_versions": ["1.3"], "description": "PRIVATE-DATA"}
                        ],
                    },
                    {"name": "unknown", "skip_reason": "PRIVATE-REASON"},
                ]
            }
        )
    )
    report = load_pip_audit(path, ORIGIN)
    assert [f.status for f in report.findings] == [Status.OBSERVED, Status.WARNING]
    assert "TEST-ADVISORY-1" in report.findings[1].evidence
    assert "PRIVATE" not in str(report)
    response = CliRunner().invoke(
        app, ["dependencies", "--origin", ORIGIN, "--pip-audit-report", str(path), "--format", "json"]
    )
    assert response.exit_code == 0, response.output
    assert len(json.loads(response.output)["findings"]) == 2
    path.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Class": "lang-pkgs",
                        "Vulnerabilities": [
                            {
                                "PkgName": "example-package",
                                "InstalledVersion": "1.2",
                                "VulnerabilityID": "TEST-ADVISORY-2",
                                "Severity": "HIGH",
                                "Description": "PRIVATE-DATA",
                            },
                        ],
                    }
                ]
            }
        )
    )
    report = load_trivy(path, ORIGIN)
    assert report.findings[0].severity.value == "HIGH"
    assert "PRIVATE" not in str(report)


def test_dependency_malformed_and_consent(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"dependencies":[{"name":42,"version":"1","vulns":[]}]}')
    with pytest.raises(ValueError):
        load_pip_audit(path, ORIGIN)
    result = CliRunner().invoke(app, ["dependencies", "--origin", ORIGIN, "--audit-env"])
    assert result.exit_code == 1
    assert "confirm-advisory-query" in result.output


@pytest.mark.parametrize(
    "url,method,navigation",
    [
        ("http://example.test/app.js", "GET", False),
        (ORIGIN + "/app.js?secret=1", "GET", False),
        (ORIGIN + "/app.js", "POST", False),
        (ORIGIN + "/../app.js", "GET", False),
        (ORIGIN + "/app.js", "GET", True),
        (ORIGIN + "/api", "GET", False),
        ("http://127.0.0.1:8766/app.js", "GET", False),
    ],
)
def test_browser_mediator_rejects_outside(url, method, navigation):
    assert not allowed_resource(ORIGIN, url, method, navigation)


def test_browser_mediator_real_bounded_http():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "secret=PRIVATE")
            self.end_headers()
            self.wfile.write(b"<html>local</html>")

        def log_message(self, *args):
            pass

    from webscan.core.lab import LAB_WEB_PORTS

    server = None
    for port in LAB_WEB_PORTS:
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
            break
        except OSError:
            continue
    if server is None:
        pytest.fail("No local lab port available.")
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    state = {}
    route = SimpleNamespace(
        request=SimpleNamespace(url=origin + "/", method="GET", is_navigation_request=lambda: True),
        fulfill=lambda **values: state.update(values),
        abort=lambda: state.update(aborted=True),
    )
    try:
        mediator = CaptureMediator(origin, monotonic() + 5)
        mediator.handle(route)
        assert state["body"] == b"<html>local</html>"
        assert "set-cookie" not in state["headers"]
        assert "PRIVATE" not in str(mediator.entries)
        assert mediator.entries[0]["response"]["content"]["encoding"] == "base64"
        route.request.url = "http://example.test/"
        mediator.handle(route)
        assert state["aborted"] and len(mediator.entries) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_tls_real_optional_lab(tmp_path):
    pytest.importorskip("sslyze")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WebScan lab")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_file, key_file)
    server = None
    for port in (8443, 8444, 8768, 8770):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
            break
        except OSError:
            continue
    if server is None:
        pytest.fail("No fixed HTTPS lab port available.")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        raw, report = inventory_tls_lab(f"https://127.0.0.1:{port}", timeout=90)
        assert report.source == "native:sslyze-lab"
        assert report.modules == ["SSLyze local lab inventory"]

        assert not any(
            "did not execute" in item
            for item in report.limitations
        )
        assert raw and report.findings
        assert any(f.check_id == "SSLYZE-tls_1_2_cipher_suites" for f in report.findings)
        assert any(f.check_id == "SSLYZE-certificate_info" for f in report.findings)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_tls_lab_rejects_other_targets():
    with pytest.raises(ValueError):
        inventory_tls_lab("https://example.test/")
    with pytest.raises(ValueError):
        inventory_tls_lab(ORIGIN)


def test_browser_runtime_opt_in():
    import base64
    import hashlib
    import os

    if os.environ.get("WEBSCAN_RUN_BROWSER") != "1":
        pytest.skip(
            "Requires an installed sandbox-capable Playwright Chromium; enable WEBSCAN_RUN_BROWSER=1."
        )
    from webscan.core.lab import LAB_WEB_PORTS
    from webscan.integrations.browser_lab import assess_browser_lab

    asset = (
        b"document.head.insertAdjacentHTML('beforeend', '<meta name=\"generator\" content=\"BrowserLab\">');"
    )
    digest = base64.b64encode(hashlib.sha384(asset).digest()).decode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            script = self.path == "/asset.js"
            body = (
                asset
                if script
                else (
                    f'<html><head><script src="/asset.js" integrity="sha384-{digest}"></script></head><body>Lab</body></html>'
                ).encode()
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript" if script else "text/html")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = None
    for port in LAB_WEB_PORTS:
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
            break
        except OSError:
            continue
    assert server is not None
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        report = assess_browser_lab(f"http://127.0.0.1:{server.server_address[1]}", timeout=30)
        assert report.source == "native:browser-lab"
        assert any(f.check_id == "HTML-008" for f in report.findings)
        assert any(f.check_id == "HTML-010" and f.status is Status.PASS for f in report.findings)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_audit_launcher_fixed_command(monkeypatch):
    from webscan.integrations import dependency_audit

    calls = []

    class Child:
        returncode = 1

        def __init__(self, command, **kwargs):
            calls.append(command)
            kwargs["stdout"].write(
                b'{"dependencies":[{"name":"example-package","version":"1.0","vulns":[{"id":"TEST-1"}]}]}'
            )
            kwargs["stdout"].flush()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def poll(self):
            return self.returncode

    monkeypatch.setattr(dependency_audit, "find_spec", lambda _: object())
    monkeypatch.setattr(dependency_audit.subprocess, "Popen", Child)
    result = dependency_audit.audit_environment(ORIGIN)
    assert calls[0][1:5] == ["-m", "pip_audit", "--local", "--format"]
    assert "--fix" not in calls[0]
    assert result.source == "native:dependency-audit"
    assert any(f.check_id == "DEP-002" for f in result.findings)


def test_pip_audit_duplicate_advisories(tmp_path):
    import json

    from webscan.core.models import Status
    from webscan.integrations.dependency_audit import load_pip_audit

    path = tmp_path / "duplicate_audit.json"

    data = {
        "dependencies": [
            {
                "name": "example-package",
                "version": "1.0.0",
                "vulns": [
                    {
                        "id": "TEST-ADVISORY-001",
                        "fix_versions": ["1.1.0"],
                    },
                    {
                        "id": "TEST-ADVISORY-001",
                        "fix_versions": ["1.2.0"],
                    },
                    {
                        "id": "TEST-ADVISORY-002",
                        "fix_versions": ["1.3.0"],
                    },
                ],
            },
            {
                "name": "Example_Package",
                "version": "1.0.0",
                "vulns": [
                    {
                        "id": "TEST-ADVISORY-001",
                        "fix_versions": ["1.1.0"],
                    },
                ],
            },
        ]
    }

    path.write_text(
        json.dumps(data),
        encoding="utf-8",
    )

    report = load_pip_audit(
        path,
        "http://127.0.0.1:8765",
    )

    observed = [
        finding
        for finding in report.findings
        if finding.status == Status.OBSERVED
    ]

    warnings = [
        finding
        for finding in report.findings
        if finding.status == Status.WARNING
    ]

    assert len(observed) == 1
    assert len(warnings) == 2
    assert len(report.findings) == 3

    assert any(
        "1.1.0" in str(finding.evidence)
        and "1.2.0" in str(finding.evidence)
        for finding in warnings
    )
