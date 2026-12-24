import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
import requests
from typer.testing import CliRunner

from webscan.cli import app
from webscan.core.config import ScanConfig
from webscan.core.pages import read_pages

BASE = "https://example.test"


@pytest.mark.parametrize("bad", ["http://example.test", BASE + ":444", "https://other.test",
                                 "https://user@example.test/", "/relative", "https://example.test:0"])
def test_validate_entire_file(tmp_path, bad):
    path = tmp_path / "pages"
    path.write_text(BASE + "/ok\n" + bad)
    with pytest.raises(ValueError):
        read_pages(path, BASE, ScanConfig())


def test_page_limits_and_scope(tmp_path):
    path = tmp_path / "pages"
    for content in ("# empty", (BASE + "\n") * 21, "#" * 65537):
        path.write_text(content)
        with pytest.raises(ValueError):
            read_pages(path, BASE, ScanConfig())
    path.write_text("# test\nhttps://EXAMPLE.test:443/a")
    assert len(read_pages(path, BASE, ScanConfig())) == 1
    with pytest.raises(ValueError):
        read_pages(path, BASE, ScanConfig(allowed_origins=("https://other.test",)))


def test_mock_origin_and_timeout(tmp_path, monkeypatch):
    calls = []
    def fetch(self, url, **kwargs):
        calls.append(url)
        if url.endswith("/a"):
            raise requests.Timeout()
        response = requests.Response()
        response.url = url
        response.status_code = 200
        response._content = b""
        return response

    monkeypatch.setattr("webscan.cli.HTTPClient.get", fetch)
    monkeypatch.setattr("webscan.cli.TLSSecurityScanner.scan", lambda self, url: calls.append("tls") or [])
    monkeypatch.setattr("webscan.integrations.url_assessment.sslyze_url",
                        lambda url, timeout: calls.append("sslyze") or None)
    path = tmp_path / "pages"
    path.write_text(f"{BASE}/a\n{BASE}/b")
    args = ["scan", BASE, "--pages-file", str(path), "--security-headers", "--native-tls",
            "--sslyze", "--format", "json"]
    runner = CliRunner()
    assert runner.invoke(app, args).exit_code != 0
    assert calls == []
    result = runner.invoke(app, args + ["--confirm-authorized"])
    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert calls == ["tls", "sslyze", BASE + "/a", BASE + "/b"]
    assert data["pages"][0]["errors"] == ["Request timed out."]
    assert data["pages"][1]["http_status"] == 200
    assert set(data["module_seconds"]) == {"tls", "sslyze", "headers"}


def test_loopback_pages(tmp_path):
    paths = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            paths.append(self.path)
            self.send_response(302 if self.path == "/go" else 404)
            self.send_header("Location", "http://127.0.0.1:1/blocked")
            self.end_headers()

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            path = tmp_path / "pages"
            path.write_text(f"{base}/go\n{base}/other?a=1&b=2")
            args = ["scan", base, "--pages-file", str(path), "--follow-redirects",
                    "--security-headers", "--cookies", "--parallel"]
            runner = CliRunner()
            result = runner.invoke(app, args + ["--format", "json"])
            assert result.exit_code == 0, result.output
            data = json.loads(result.stdout)
            assert paths == ["/go", "/other?a=1&b=2"]
            assert [p["http_status"] for p in data["pages"]] == [302, 404]
            assert all(p["module_seconds"]["headers"] >= 0 for p in data["pages"])
            assert any(len(g["occurrences"]) == 2 for g in data["correlations"])
            for group in data["correlations"]:
                for occurrence in group["occurrences"]:
                    page = data["pages"][occurrence["page_index"]]
                    assert occurrence["url"] == page["target"]
                    assert occurrence["evidence"] == page["findings"][occurrence["finding_index"]]["evidence"]
            output = tmp_path / "report.html"
            result = runner.invoke(app, args + ["--format", "html", "-o", str(output)])
            assert result.exit_code == 0
            assert "a=1&amp;b=2" in output.read_text()
            result = runner.invoke(app, args)
            assert result.exit_code == 0 and "Pages 2/2" in result.output
        finally:
            server.shutdown()
            thread.join()


def test_deadline_stops_before_next_page(tmp_path, monkeypatch):
    import time
    calls = []

    def fetch(self, url, **kwargs):
        calls.append(url)
        time.sleep(0.12)
        raise requests.Timeout()

    monkeypatch.setattr("webscan.cli.HTTPClient.get", fetch)
    path = tmp_path / "pages"
    path.write_text(f"{BASE}/a\n{BASE}/b")
    result = CliRunner().invoke(app, ["scan", BASE, "--pages-file", str(path),
                                     "--deadline", "0.1", "-sh", "--format", "json"])
    assert result.exit_code == 1
    assert calls == [BASE + "/a"]
    assert json.loads(result.stdout)["unattempted"] == [BASE + "/b"]
