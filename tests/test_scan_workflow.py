import json
import os
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from unittest.mock import patch

import pytest
import requests
from typer.testing import CliRunner

from webscan.cli import app

runner = CliRunner()


class FixtureHandler(BaseHTTPRequestHandler):
    paths: list[str] = []
    frame_protected = False

    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            # TLS diagnostics close the connection without issuing an HTTP request.
            pass

    def do_GET(self):
        self.paths.append(self.path)
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", "/page")
            self.end_headers()
            return
        if self.path == "/page":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            if self.frame_protected:
                self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(b'<form action="/secret"><input type="password" name="password"></form><img src="/asset">')
            return
        if self.path == "/error":
            self.send_response(500)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b'Traceback (most recent call last):\n  File "/fixture.py", line 42\n')
            return
        self.send_error(404)

    def log_message(self, *args):
        pass


@contextmanager
def local_server(tls_context=None, handler=FixtureHandler):
    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    except PermissionError:
        if os.environ.get("WEBSCAN_REQUIRE_LOOPBACK") == "1":
            raise
        pytest.skip("Environment does not permit binding a loopback HTTP socket.")
    FixtureHandler.paths.clear()
    FixtureHandler.frame_protected = False
    with server:
        scheme = "https" if tls_context else "http"
        if tls_context:
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"{scheme}://127.0.0.1:{server.server_address[1]}"
        finally:
            server.shutdown()
            thread.join(timeout=2)


def test_real_loopback_assessment_and_report_conversion(tmp_path):
    with local_server() as origin:
        config = tmp_path / "scope.json"
        config.write_text(json.dumps({
            "allowed_origins": [origin],
            "modules": ["response-policy", "html"],
            "follow_redirects": True,
        }))
        destination = tmp_path / "scan.json"
        result = runner.invoke(app, [
            "scan", f"{origin}/start", "--config", str(config),
            "--format", "json", "--output", str(destination),
        ])
        assert result.exit_code == 0, result.output
        assert FixtureHandler.paths == ["/start", "/page"]
    report = json.loads(destination.read_text())
    assert report["final_url"] == f"{origin}/page"
    assert report["modules"] == ["response-policy", "html"]
    assert {item["check_id"] for item in report["findings"]} == {"POL-001", "HTML-004", "HTML-005"}
    assert report["severity_statistics"]["MEDIUM"] == 2
    html = runner.invoke(app, ["report", str(destination), "--format", "html", "--min-severity", "medium"])
    assert html.exit_code == 0
    assert "Password form defaults to GET" in html.output
    assert "Cross-origin response policy" not in html.output


def test_outside_scope_and_unknown_module_stop_before_connecting(tmp_path):
    config = tmp_path / "scope.json"
    config.write_text('{"allowed_origins": ["https://allowed.test"]}')
    with patch("webscan.cli.HTTPClient") as client:
        denied = runner.invoke(app, ["scan", "https://outside.test", "--config", str(config)])
        invalid = runner.invoke(app, ["scan", "https://allowed.test", "-m", "typo"])
    with patch("webscan.cli.TLSSecurityScanner") as scanner:
        denied_tls = runner.invoke(app, ["tls", "https://outside.test", "--config", str(config)])
    assert denied.exit_code == invalid.exit_code == 1
    assert "outside" in denied.output and "Unknown modules" in invalid.output
    assert denied_tls.exit_code == 1 and "outside" in denied_tls.output
    client.assert_not_called()
    scanner.assert_not_called()


def test_failed_request_remains_a_parseable_report():
    with patch("webscan.cli.HTTPClient") as client:
        client.return_value.__enter__.return_value.get.side_effect = requests.Timeout
        result = runner.invoke(app, ["scan", "https://example.test", "--format", "json"])
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    assert report["errors"] == ["Request timed out."]
    assert report["findings"] == []
    assert report["final_url"] is None
    assert report["module_coverage"]["headers"].startswith("NOT_TESTED")


def test_real_http_error_evidence_and_coverage():
    with local_server() as origin:
        result = runner.invoke(app, ["scan", f"{origin}/error", "--format", "json"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["http_status"] == 500
    assert report["module_coverage"]["html"].startswith("NOT_APPLICABLE")
    assert report["module_coverage"]["tls"].startswith("NOT_APPLICABLE")
    assert any(item["check_id"] == "HDR-008" for item in report["findings"])
    assert "/fixture.py" not in result.stdout


def test_real_http_history_and_policy_change(tmp_path):
    from webscan.reporting.scan_report import load_scan_report

    snapshots = tmp_path / "history"
    with local_server() as origin:
        args = ["scan", f"{origin}/page", "-m", "headers", "--history", str(snapshots),
                "--format", "json", "--min-severity", "critical"]
        before = runner.invoke(app, args)
        FixtureHandler.frame_protected = True
        after = runner.invoke(app, args)
        assert FixtureHandler.paths == ["/page", "/page"]
    assert before.exit_code == after.exit_code == 0
    assert json.loads(before.stdout)["findings"] == []
    first, second = sorted(snapshots.glob("*.json"))
    assert load_scan_report(first).dataset_complete is True
    changes = runner.invoke(app, ["compare", str(first), str(second), "--json"])
    change, = json.loads(changes.stdout)["changes"]
    assert change["check_id"] == "HDR-003" and change["status"] == "NO_LONGER_OBSERVED"


def test_cancelled_scan_exports_a_partial_result():
    with patch("webscan.cli.HTTPClient") as client:
        client.return_value.__enter__.return_value.get.side_effect = KeyboardInterrupt
        result = runner.invoke(app, ["scan", "https://example.test", "--format", "json"])
    assert result.exit_code == 130
    report = json.loads(result.stdout)
    assert report["cancelled"] is True and report["dataset_complete"] is False
    assert report["source"] == "native"
    assert report["module_coverage"]["tls"].startswith("NOT_TESTED")


def test_loopback_deadline_marks_unreached_checks():
    from time import sleep

    class TrickleHandler(FixtureHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            try:
                for _ in range(6):
                    self.wfile.write(b"x" * 8192)
                    self.wfile.flush()
                    sleep(0.08)
            except (BrokenPipeError, ConnectionResetError):
                pass

    with local_server(handler=TrickleHandler) as origin:
        result = runner.invoke(app, ["scan", origin, "--deadline", "0.2", "--timeout", "1", "--format", "json"])
    assert result.exit_code == 1, result.output
    report = json.loads(result.stdout)
    assert not report["dataset_complete"]
    assert report["module_coverage"]["headers"].startswith("NOT_TESTED - Deadline")
    assert report["module_coverage"]["tls"].startswith("NOT_TESTED - Deadline")
    assert "Assessment deadline exhausted." in report["errors"]


def test_isolated_scan_real_loopback_and_history(tmp_path):
    with local_server() as origin:
        result = runner.invoke(app, [
            "scan", origin + "/page", "-m", "html", "--deadline", "5", "--strict-deadline",
            "--format", "json", "--history", str(tmp_path),
        ])
        assert result.exit_code == 0, result.output
        assert FixtureHandler.paths == ["/page"]
    report = json.loads(result.stdout)
    assert report["dataset_complete"] is True
    assert report["http_status"] == 200
    assert report["module_coverage"]["html"].startswith("COMPLETED")
    assert report["module_coverage"]["headers"].startswith("NOT_TESTED")
    assert {item["check_id"] for item in report["findings"]} == {"HTML-004", "HTML-005"}
    assert len(list(tmp_path.glob("scan-*.json"))) == 1


def test_isolated_deadline_stops_stalled_loopback_request():
    from threading import Event
    from time import monotonic

    received = Event()
    release = Event()

    class StalledHandler(FixtureHandler):
        def do_GET(self):
            received.set()
            release.wait(timeout=10)

    with local_server(handler=StalledHandler) as origin:
        started = monotonic()
        try:
            result = runner.invoke(app, [
                "scan", origin, "--deadline", "1.5", "--strict-deadline", "--format", "json",
            ])
            elapsed = monotonic() - started
        finally:
            release.set()
    assert received.is_set()
    assert elapsed < 4.0
    assert result.exit_code == 1, result.output
    report = json.loads(result.stdout)
    assert report["dataset_complete"] is False
    assert report["http_status"] is None
    assert "Assessment deadline exhausted." in report["errors"]
    assert all(status.startswith("NOT_TESTED") for status in report["module_coverage"].values())


def test_isolated_cli_validation_before_start():
    with patch("webscan.cli.run_isolated_scan") as isolated:
        for args in (
            ["scan", "http://127.0.0.1:8765", "--strict-deadline"],
            ["scan", "http://127.0.0.1:8765", "--strict-deadline", "--deadline", "2", "--show-headers"],
            ["tls", "https://127.0.0.1:8443", "--strict-deadline"],
        ):
            assert runner.invoke(app, args).exit_code == 1
        isolated.assert_not_called()
