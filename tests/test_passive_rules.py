import json
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

import pytest
from requests import Response
from typer.testing import CliRunner
from urllib3._collections import HTTPHeaderDict

from webscan.cli import app
from webscan.core.models import Finding, Severity, Status
from webscan.integrations import url_assessment as tools
from webscan.modules.cookies import CookieSecurityScanner
from webscan.modules.document import DocumentSecurityScanner
from webscan.modules.headers import SecurityHeadersScanner
from webscan.modules.response_policy import ResponsePolicyScanner
from webscan.reporting.scan_report import parse_scan_report

URL = "https://example.test/page"


def capture(**headers):
    response = Response()
    response.status_code = 200
    response.url = URL
    response.headers["Content-Type"] = "text/html"
    response.headers.update(headers)
    response._content = b"<html></html>"
    return response


@pytest.mark.parametrize("name,status", [
    ("sessionid", Status.MISSING), ("__Host-session", Status.MISSING),
    ("XSRF-TOKEN", Status.OBSERVED), ("csrftoken", Status.OBSERVED),
    (".AspNetCore.Antiforgery.a", Status.OBSERVED), ("token", Status.SKIPPED),
    ("session_csrf_token", Status.OBSERVED), ("authenticity", Status.SKIPPED),
])
def test_cookie_purpose(name, status):
    r = capture()
    r.raw = SimpleNamespace(headers=HTTPHeaderDict({"Set-Cookie": f"{name}=privatevalue; Secure; Path=/"}))
    items = CookieSecurityScanner().scan(r)
    item = next(f for f in items if f.check_id == "CK-002-1")
    assert item.status == status
    assert "privatevalue" not in str(items)
    if status == Status.OBSERVED:
        assert "CSRF" in item.evidence and item.severity == Severity.INFO


@pytest.mark.parametrize("policy,expected", [
    ("same-site", Status.OBSERVED), ("cross-origin", Status.OBSERVED),
    ("same-origin, same-site", Status.WARNING), ("", Status.WARNING), (None, None),
])
def test_resource_declaration(policy, expected):
    r = capture()
    if policy is not None:
        r.headers["Cross-Origin-Resource-Policy"] = policy
    r.status_code = 204
    items = {f.check_id: f.status for f in SecurityHeadersScanner().scan(r)}
    assert items.get("HDR-011") == expected
    assert items["HDR-002"] == Status.SKIPPED


@pytest.mark.parametrize("cache,expected", [
    ("max-age=0, s-maxage=60", set()), ('max-age="42"', set()),
    ("max-age=-1", {"POL-005"}), ("max-age=0, max-age=60", {"POL-005"}),
    ('private="Set-Cookie", public', {"POL-006"}), ("private, no-store", set()),
])
def test_cache_declarations(cache, expected):
    items = ResponsePolicyScanner().scan(capture(**{"Cache-Control": cache}))
    assert {f.check_id for f in items} == expected
    assert all(f.status == Status.OBSERVED for f in items)


@pytest.mark.parametrize("action,method,extra,found", [
    ("https://other.test/s?secret=1", "post", "", True),
    ("https://example.test:443/s", "post", "", False),
    ("//other.test", "dialog", "", False),
    ("//other.test", "post", "disabled", False),
    ("//other.test", "post", "form=elsewhere", False),
])
def test_password_form(action, method, extra, found):
    html = f'<form action="{action}" method="{method}"><input type=password name=p {extra}></form>'
    results = DocumentSecurityScanner().scan_html(html, URL)
    assert any(f.check_id == "HTML-010" for f in results) == found
    assert "secret" not in str(results)


def test_meta_and_override():
    html = """<template><meta name=referrer content=unsafe-url></template>
    <meta name=referrer content=no-referrer><meta name=referrer content=unsafe-url>
    <form method=post><input type=password name=p><button formaction="//id.test"></button></form>"""
    items = DocumentSecurityScanner().scan_html(html, URL)
    assert [item.check_id for item in items] == ["HTML-011", "HTML-010"]
    assert all(item.status == Status.OBSERVED for item in items)


def emulate(command, output, timeout, **kwargs):
    assert "-passive" in command and "-u" not in command
    path = Path(Path(command[command.index("-l")+1]).read_text().strip())
    assert "secret" not in path.read_text() and URL not in path.read_text()
    ids = [Path(command[i+1]).stem for i, part in enumerate(command) if part == "-t"]
    output.write_text("\n".join(json.dumps({"host": str(path), "template-id": key}) for key in ids))


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/test/nuclei")
    monkeypatch.setattr(tools, "_run", emulate)


def test_offline_boundaries(offline, monkeypatch):
    r = capture(**{"Content-Type": "application/json", "Set-Cookie": "secret"})
    assert [f.check_id for f in tools.nuclei_findings(r)] == ["NUCLEI-webscan-url-nosniff"]
    r.headers["X-Content-Type-Options"] = "nosniff"
    with pytest.raises(ValueError, match="contradicts"):
        tools.nuclei_findings(r)
    r.headers["X-Content-Type-Options"] = "bad\r\nInjected: x"
    with pytest.raises(ValueError, match="Unsupported"):
        tools.nuclei_findings(r)
    r.status_code = 304
    assert tools.nuclei_findings(r)[0].status == Status.SKIPPED
    monkeypatch.setattr(tools, "_run", lambda *args, **kwargs: None)
    assert tools.nuclei_findings(capture())[0].status == Status.SKIPPED


def test_three_sources_and_timings(offline, tmp_path):
    alert = Finding("ZAP", "Missing header", Severity.LOW, Status.WARNING, "ZAP details",
                    "one instance", "Review", check_id="ZAP-10021", target="https://example.test")
    with patch("webscan.cli.HTTPClient") as client, patch.object(tools, "zap_findings", return_value=[alert]):
        client.return_value.__enter__.return_value.get.return_value = capture()
        args = ["scan", URL, "-sh", "-nu", "-z", "--parallel"]
        runner = CliRunner()
        result = runner.invoke(app, args + ["--format", "json"])
        assert result.exit_code == 0, result.output
        data = json.loads(result.stdout)
        assert set(data["module_seconds"]) == {"headers", "zap", "nuclei"}
        assert parse_scan_report(data).module_seconds == data["module_seconds"]
        assert "Module times" in runner.invoke(app, args).stdout
        assert "Module Seconds" in runner.invoke(app, args + ["--format", "html"]).stdout
        path = tmp_path / "pages"
        path.write_text(URL)
        result = runner.invoke(app, args + ["--pages-file", str(path), "--format", "json"])
        page = json.loads(result.stdout)["pages"][0]
        for report in (page, data):
            items = {f["check_id"]: f["evidence"] for f in report["findings"]}
            assert "ZAP-10021" not in items
            assert all(s in items["HDR-004"] for s in ("one instance", "ZAP-10021", "NUCLEI-webscan-url-nosniff"))
            assert "NUCLEI-webscan-url-csp" in items["HDR-002"]
            assert "NUCLEI-webscan-url-referrer" in items["HDR-005"]
        data.pop("module_seconds")
        assert parse_scan_report(data).module_seconds == {}
        for invalid in (-1, True, float("inf"), "0"):
            with pytest.raises(ValueError):
                parse_scan_report(dict(data, module_seconds={"headers": invalid}))


def test_unverified_policy_is_not_a_pass():
    r = capture(**{"Permissions-Policy": "unparsed", "Content-Security-Policy": "frame-ancestors"})
    scanner = SecurityHeadersScanner()
    assert scanner.check_permissions_policy(r).status == Status.OBSERVED
    assert scanner.check_clickjacking(r).status == Status.OBSERVED


def test_failed_module_keeps_duration():
    with patch("webscan.cli.HTTPClient") as client, patch.object(tools, "nuclei_findings", side_effect=ValueError):
        client.return_value.__enter__.return_value.get.return_value = capture()
        result = CliRunner().invoke(app, ["scan", URL, "-nu", "--format", "json"])
        assert result.exit_code == 1
        data = json.loads(result.stdout)
        assert data["module_seconds"]["nuclei"] >= 0
        assert data["module_coverage"]["nuclei"].startswith("ERROR")
        assert not data["findings"]


def test_malformed_header_not_merged_with_missing_zap_alert(offline):
    alert = Finding("ZAP", "Missing header", Severity.LOW, Status.WARNING, "ZAP details",
                    "one instance", "Review", check_id="ZAP-10021", target="https://example.test")
    with patch("webscan.cli.HTTPClient") as client, patch.object(tools, "zap_findings", return_value=[alert]):
        client.return_value.__enter__.return_value.get.return_value = capture(**{"X-Content-Type-Options": "bad"})
        result = CliRunner().invoke(app, ["scan", URL, "-sh", "-nu", "-z", "--format", "json"])
        assert result.exit_code == 0
        items = {f["check_id"]: f["evidence"] for f in json.loads(result.stdout)["findings"]}
        assert "ZAP-10021" in items
        assert "NUCLEI-webscan-url-nosniff" in items["HDR-004"]
