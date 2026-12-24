import json
from time import monotonic
from unittest.mock import patch

from requests import Response
from typer.testing import CliRunner

from webscan.cli import app
from webscan.core.config import ScanConfig
from webscan.core.scanner import run_scan
from webscan.reporting.scan_report import parse_scan_report

BASE = "https://example.test"
runner = CliRunner()


def response():
    r = Response()
    r.url = BASE + "/a"
    r.status_code = 200
    r._content = b"<html></html>"
    r.headers["Content-Type"] = "text/html"
    return r


def test_http_timing_and_deadline_before_client():
    with patch("webscan.cli.HTTPClient") as factory:
        result, _ = run_scan(
            BASE,
            ScanConfig(),
            {"one": lambda r: []},
            None,
            client_factory=factory,
            deadline_at=monotonic() - 1,
        )
        assert result.errors and not result.module_seconds
        factory.assert_not_called()
        factory.return_value.__enter__.return_value.get.return_value = response()
        result = runner.invoke(app, ["scan", BASE, "-sh", "-html", "--parallel", "--format", "json"])
        parsed = parse_scan_report(json.loads(result.stdout))
        assert 0 <= parsed.http_seconds <= parsed.duration_seconds + 0.000001
        assert list(parsed.module_seconds) == ["headers", "html"]


def test_local_discovery_review_and_scope(tmp_path):
    html = tmp_path / "input.html"
    xml = tmp_path / "sitemap.xml"
    approved = tmp_path / "approved.txt"
    html.write_text("""<base href="/docs/"><a href="a#part"><a href="/docs/a">
    <a href="//other.test/"><a href="/%64elete"><a href="/sign-out">
    <a href="/?token=secret"><form action="/submit"><template><a href="/ignored"></template>""")
    xml.write_text(f"<urlset><url><loc>{BASE}/docs/a</loc></url><url><loc>{BASE}/b</loc></url></urlset>")
    args = ["discover", BASE + "/page", "--html-file", str(html), "--sitemap", str(xml)]
    with patch("requests.Session.request") as http:
        rows = json.loads(runner.invoke(app, args).stdout)
        assert [row["url"] for row in rows] == [BASE + "/docs/a", BASE + "/b"]
        assert rows[0]["sources"] == ["html", "sitemap"] and rows[0]["state"] == "discovered"
        assert (
            runner.invoke(app, args + ["--approve", BASE + "/unlisted", "-o", str(approved)]).exit_code != 0
        )
        args += ["--approve", BASE + "/b", "-o", str(approved)]
        assert runner.invoke(app, args).exit_code == 0
        assert approved.read_text() == BASE + "/b\n"
        assert runner.invoke(app, args).exit_code != 0
        xml.write_text("<!DOCTYPE doc><urlset/>")
        assert runner.invoke(app, args[:-4]).exit_code != 0
        http.assert_not_called()


def test_static_declarations_and_raw_fields():
    from types import SimpleNamespace

    from urllib3._collections import HTTPHeaderDict

    from webscan.modules.cookies import CookieSecurityScanner
    from webscan.modules.document import DocumentSecurityScanner
    from webscan.modules.headers import SecurityHeadersScanner

    r = response()
    r._content = b'<script>secret</script><script type="application/json">{}</script><iframe sandbox="allow-scripts allow-same-origin"></iframe>'
    items = DocumentSecurityScanner().scan(r)
    assert {i.check_id for i in items} == {"HTML-012", "HTML-013"}
    assert "1 script" in items[0].evidence and "secret" not in str(items)
    raw = HTTPHeaderDict()
    raw.add("X-Frame-Options", "DENY")
    raw.add("X-Frame-Options", "SAMEORIGIN")
    raw.add("Set-Cookie", "sid=secret; Max-Age=unknown; Expires=invalid")
    r.raw = SimpleNamespace(headers=raw)
    assert any(
        i.check_id == "HDR-012" and "different" in i.evidence for i in SecurityHeadersScanner().scan(r)
    )
    cookies = CookieSecurityScanner().scan(r)
    assert {"CK-010-1", "CK-011-1"} <= {i.check_id for i in cookies}
    assert "secret" not in str(cookies)


def test_declared_inventory_is_local_only(tmp_path):
    path = tmp_path / "inventory"
    args = ["dependencies", "--origin", BASE, "--format", "json"]
    for flag, content in [
        ("--requirements", "Django_test==1.0\ndjango-test==1.0\n-r private\nunsafe>=2"),
        ("--pipfile-lock", '{"default":{"Django_test":{"version":"==1.0"}}}'),
        (
            "--sbom",
            '{"bomFormat":"CycloneDX","components":[{"type":"library","name":"django-test","version":"1.0"}]}',
        ),
    ]:
        path.write_text(content)
        data = json.loads(runner.invoke(app, [*args, flag, str(path)]).stdout)
        (item,) = data["findings"]
        assert item["status"] == "OBSERVED" and item["evidence"] == "django-test 1.0"
        assert "private" not in str(data)
    path.write_text('{"components":[]}')
    assert runner.invoke(app, [*args, "--sbom", str(path)]).exit_code != 0


def test_offline_template_selection_and_cookie_minimization(monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace

    from urllib3._collections import HTTPHeaderDict

    from webscan.integrations import url_assessment

    r = response()
    r.headers["Cache-Control"] = "no-store"
    r.raw = SimpleNamespace(headers=HTTPHeaderDict({"Set-Cookie": "session=secret; SameSite=None"}))

    def inspect(command, output, timeout, **kwargs):
        assert "-passive" in command and BASE not in str(command)
        capture = Path(Path(command[command.index("-l") + 1]).read_text().strip())
        assert "secret" not in capture.read_text() and "SameSite=None" in capture.read_text()
        keys = [Path(command[i + 1]).stem for i, arg in enumerate(command) if arg == "-t"]
        assert "webscan-url-cookie" in keys and "webscan-url-hsts" in keys
        output.write_text(json.dumps({"host": str(capture), "template-id": "webscan-url-cookie"}))

    monkeypatch.setattr(url_assessment, "resolve_tool", lambda name: "/fixture")
    monkeypatch.setattr(url_assessment, "_run", inspect)
    (item,) = url_assessment.nuclei_findings(r)
    assert item.status.value == "OBSERVED" and "secret" not in str(item)


def test_multi_exports_redact_and_validate(tmp_path):
    import pytest

    from webscan.reporting.pages import combine_pages

    path = tmp_path / "pages"
    path.write_text(BASE + "/a?%74oken=secret")
    args = ["scan", BASE, "--pages-file", str(path), "-sh", "--format"]
    with patch("webscan.cli.HTTPClient") as factory:
        factory.return_value.__enter__.return_value.get.return_value = response()
        result = runner.invoke(app, args + ["json"])
        assert "secret" not in result.stdout
        data = json.loads(result.stdout)
        assert data["correlations"][0]["affected_pages"] == [data["pages"][0]["target"]]
        assert combine_pages(data).findings
        data["pages"][0]["final_url"] = "https://outside.test"
        with pytest.raises(ValueError):
            combine_pages(data)
        for fmt, signature in [("csv", b"record_type"), ("html", b"<!doctype"), ("pdf", b"%PDF")]:
            output = tmp_path / ("report." + fmt)
            result = runner.invoke(app, args + [fmt, "-o", str(output)])
            assert result.exit_code == 0, result.output
            assert output.read_bytes().startswith(signature) and b"secret" not in output.read_bytes()


def test_profiles_diagnostics_and_authorization(monkeypatch):
    monkeypatch.setenv("WEBSCAN_NUCLEI_BIN", "/missing/webscan/tests")
    from webscan.integrations.tools import executable

    assert executable("nuclei") is None
    for command in ("modules", "doctor"):
        result = runner.invoke(app, [command])
        assert result.exit_code == 0 and "Nuclei" in result.stdout and "SQLMap" in result.stdout
    with patch("webscan.cli.HTTPClient") as factory:
        args = ["scan", BASE, "--profile", "quick"]
        for flags in (["--sslyze"], ["-sh"], ["--whatweb"]):
            assert runner.invoke(app, args + flags).exit_code == 1
        factory.assert_not_called()
        factory.return_value.__enter__.return_value.get.return_value = response()
        result = runner.invoke(app, args + ["--format", "json"])
        assert json.loads(result.stdout)["modules"] == ["headers", "cookies", "response-policy"]


def test_batched_alert_attribution_and_failure(tmp_path):
    import pytest

    from webscan.integrations.zap_json import load_zap_report

    a, b = BASE + "/a", BASE + "/b"
    alert = {
        "confidence": "2",
        "riskcode": "1",
        "pluginid": "10021",
        "alert": "Missing",
        "instances": [{"uri": a, "evidence": "private"}, {"uri": b}, {"uri": b}],
    }
    payload = {"@version": "1", "site": [{"@name": BASE, "alerts": [alert]}]}
    path = tmp_path / "alerts.json"
    path.write_text(json.dumps(payload))
    findings = load_zap_report(path, captured_urls={a, b}).findings
    assert [f.target for f in findings] == [a, b] and "2 listed" in findings[1].evidence
    assert "private" not in str(findings)
    with pytest.raises(ValueError):
        load_zap_report(path, captured_urls={a})
    pages = tmp_path / "pages"
    pages.write_text(a + "\n" + b)
    args = ["scan", BASE, "-sh", "-z", "--pages-file", str(pages), "--format", "json"]
    first, second = response(), response()
    second.url = b
    with (
        patch("webscan.cli.HTTPClient") as client,
        patch("webscan.integrations.url_assessment.zap_batch") as batch,
    ):
        client.return_value.__enter__.return_value.get.side_effect = [first, second, first, second]
        batch.return_value = {a: [], b: []}
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output
        batch.assert_called_once()
        data = json.loads(result.stdout)
        assert "zap" in data["module_seconds"]
        assert all(p["module_coverage"]["zap"].startswith("NOT_TESTED") for p in data["pages"])
        batch.side_effect = ValueError("secret")
        result = runner.invoke(app, args)
        assert result.exit_code == 1 and "secret" not in result.stdout
        assert all(p["findings"] and p["errors"] for p in json.loads(result.stdout)["pages"])


def test_history_dedup_and_redaction(tmp_path):
    path = tmp_path / "list"
    path.write_text(BASE + "/a?token=private#fragment\n" + BASE + ":443/a?token=private")
    history = tmp_path / "history"
    with patch("webscan.cli.HTTPClient") as client:
        client.return_value.__enter__.return_value.get.return_value = response()
        result = runner.invoke(
            app,
            [
                "scan",
                BASE,
                "-sh",
                "--pages-file",
                str(path),
                "--history",
                str(history),
                "--format",
                "json",
                "--min-severity",
                "critical",
            ],
        )
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["statistics"]["results"] == 0
        client.return_value.__enter__.return_value.get.assert_called_once()
        (file,) = history.glob("*.json")
        assert "private" not in file.read_text() and json.loads(file.read_text())["findings"]
        assert runner.invoke(app, ["compare", str(file), str(file)]).exit_code == 0


def test_reporting_index_and_conflicting_legacy_ids():
    from webscan.core.models import finding_identity
    from webscan.modules.document import DocumentSecurityScanner

    (item,) = DocumentSecurityScanner().scan_html(
        '<form method=post action="https://id.test"><input type=password name=p></form>', BASE
    )
    assert item.check_id == "HTML-010" and finding_identity(item)[2] == "HTML-014"
    with patch("webscan.cli.HTTPClient") as client:
        client.return_value.__enter__.return_value.get.return_value = response()
        args = ["scan", BASE, "-sh", "--format", "json"]
        data = json.loads(runner.invoke(app, args).stdout)
        index = data["finding_index"]
        again = json.loads(runner.invoke(app, args).stdout)["finding_index"]
        assert [r["finding_id"] for r in index] == [r["finding_id"] for r in again]
        assert next(row for row in index if row["rule"] == "HDR-003")["cwe"] == ["CWE-1021"]


def test_timeout_cleanup_and_har_privacy(tmp_path):
    import sys

    import pytest

    from webscan.integrations.url_assessment import _har_entry, _wait_tool

    with pytest.raises(ValueError, match="deadline"):
        _wait_tool([sys.executable, "-c", "import time; time.sleep(5)"], 0.1, cwd=tmp_path)
    r = response()
    r.headers.update({"Set-Cookie": "sid=private; Secure", "X-API-Key": "private"})
    entry = _har_entry(r)
    assert "private" not in str(entry) and "Secure" in str(entry)


def test_origin_cross_references_preserve_inventory_and_status():
    from webscan.core.models import Finding, ScanReport, Severity, Status, link_origin_evidence

    def item(key, check, evidence, target=BASE):
        return Finding(
            key,
            check,
            Severity.INFO,
            Status.OBSERVED,
            "",
            evidence,
            "",
            target=target,
            scanner_key=key,
            check_id=check,
        )

    findings = [
        item("tls", "TLS-008", "Negotiated protocol: TLSv1.3"),
        item("sslyze", "SSLYZE-tls_1_3_cipher_suites", "inventory"),
        item("headers", "HDR-007", "Server: nginx/1.2"),
        item("whatweb", "WHATWEB-nginx", "signature"),
        item("whatweb", "WHATWEB-nginx", "other", "https://other.test"),
    ]
    report = ScanReport(BASE, BASE, 200, "Unavailable", None, [], findings, [], [])
    linked = link_origin_evidence(report)
    assert len(linked.findings) == 5 and linked.findings[0].status == Status.OBSERVED
    assert "SSLYZE-tls_1_3_cipher_suites" in linked.findings[0].evidence
    assert linked.findings[2].evidence.count("WHATWEB-nginx") == 1
    assert linked.findings[1] == findings[1]


def test_reexport_does_not_trust_aggregate_counts(tmp_path):
    infile = tmp_path / "pages"
    infile.write_text(BASE + "/a")
    with patch("webscan.cli.HTTPClient") as client:
        client.return_value.__enter__.return_value.get.return_value = response()
        data = json.loads(
            runner.invoke(app, ["scan", BASE, "-sh", "--pages-file", str(infile), "--format", "json"]).stdout
        )
    data["statistics"]["results"] = 999999
    data["correlations"] = [{"evidence": "private"}]
    path = tmp_path / "report.json"
    path.write_text(json.dumps(data))
    with patch("requests.Session.request") as network:
        result = runner.invoke(app, ["report", str(path), "--format", "json"])
        assert result.exit_code == 0
        assert "private" not in result.stdout
        flat = json.loads(result.stdout)
        assert flat["source"] == "imported:webscan-pages"
        assert len(flat["findings"]) == len(data["pages"][0]["findings"])
        network.assert_not_called()
