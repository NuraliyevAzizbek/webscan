import json
from base64 import b64encode
from dataclasses import replace
from hashlib import new

import pytest
from typer.testing import CliRunner

from webscan.cli import app
from webscan.core.models import Finding, ScanReport, Severity, Status, deduplicate_findings
from webscan.reporting.history import compare_reports, recent_snapshots, save_snapshot
from webscan.reporting.scan_report import load_scan_report

runner = CliRunner()
URL = "https://example.test/account"


def finding(status=Status.WARNING, check_id="CK-001-1", severity=Severity.MEDIUM):
    return Finding(
        module="Cookie Security", title="sessionid: Secure", severity=severity,
        status=status, description="", evidence="Test evidence", recommendation="Review Secure.",
        check_id=check_id, target=URL, scanner_key="cookies", subject="session-scope",
    )


def report(findings, **updates):
    return replace(ScanReport(
        target=URL, final_url=URL, http_status=200, started_at="2026-01-01T01:23:45+00:00",
        duration_seconds=1.0, modules=["cookies"], findings=findings, errors=[], limitations=[],
        module_coverage={"cookies": "COMPLETED - Available evidence evaluated"}, dataset_complete=True,
    ), **updates)


def test_history_roundtrip_and_cookie_reordering(tmp_path):
    old = report([finding()])
    new = report([finding(Status.PASS, "CK-001-4", Severity.INFO)])
    first = save_snapshot(tmp_path, old)
    second = save_snapshot(tmp_path, new)
    assert first != second
    assert load_scan_report(first) == old
    entries, errors = recent_snapshots(tmp_path, 2)
    assert len(entries) == 2 and not errors
    result = runner.invoke(app, ["compare", str(first), str(second), "--json"])
    change, = json.loads(result.stdout)["changes"]
    assert change["status"] == "NO_LONGER_OBSERVED"
    assert change["check_id"] == "CK-001"


def test_comparison_does_not_resolve_filtered_unavailable_or_skipped_checks():
    old = report([finding()])
    for candidate in (
        report([finding()]).filtered(Severity.CRITICAL),
        report([], module_coverage={"cookies": "NOT_TESTED - HTTP response unavailable"}),
        report([finding(Status.SKIPPED, severity=Severity.INFO)]),
        report([], dataset_complete=None),
    ):
        change, = compare_reports(old, candidate)
        assert change.status == "UNVERIFIED_CURRENT"


def test_comparison_reports_changed_severity_and_rejects_different_page():
    old = report([finding()])
    change, = compare_reports(old, report([finding(severity=Severity.HIGH)]))
    assert change.status == "CHANGED"
    with pytest.raises(ValueError, match="different final URLs"):
        compare_reports(old, report([], final_url=URL + "/other"))


def test_deduplication_keeps_distinct_cookie_subjects():
    original = finding()
    repeat = replace(original, check_id="CK-001-2")
    different_scope = replace(original, check_id="CK-001-3", subject="another-cookie-path")
    assert deduplicate_findings([original, repeat, different_scope]) == [original, different_scope]


def digest(algorithm, data):
    return algorithm + "-" + b64encode(new(algorithm, data).digest()).decode()


def test_sri_command_checks_local_bytes_and_strongest_digest(tmp_path):
    resource = tmp_path / "asset.js"
    content = b"console.log('fixture')\n"
    resource.write_bytes(content)
    weak = digest("sha256", content)
    wrong = digest("sha512", b"other bytes")
    right = digest("sha512", content)
    passed = runner.invoke(app, ["sri", str(resource), "--integrity", f"{weak} {wrong} {right}"])
    assert passed.exit_code == 0 and "sha512" in passed.output
    failed = runner.invoke(app, ["sri", str(resource), "--integrity", f"{weak} {wrong}"])
    assert failed.exit_code == 1 and "mismatch (sha512)" in failed.output
    for metadata in (f"{weak} sha512-AAAA", "sha384-invalid"):
        invalid = runner.invoke(app, ["sri", str(resource), "--integrity", metadata])
        assert invalid.exit_code == 1 and "Invalid integrity metadata" in invalid.output


def test_inspect_saved_dom_has_no_http_status(tmp_path):
    source = tmp_path / "capture.html"
    source.write_text('<meta name="generator" content="Example engine">', encoding="utf-8")
    result = runner.invoke(app, ["inspect-html", str(source), "--origin", URL, "--format", "json"])
    assert result.exit_code == 0, result.output
    output = json.loads(result.stdout)
    assert output["http_status"] is None
    assert output["findings"][0]["check_id"] == "HTML-008"
    assert "offline" in output["limitations"][0]


def test_config_scope_preview_leaves_network_unused(tmp_path):
    source = tmp_path / "scope.json"
    source.write_text('{"require_scope":true,"allowed_origins":["https://example.test"]}', encoding="utf-8")
    allowed = runner.invoke(app, ["config", "--file", str(source), "--target", URL])
    refused = runner.invoke(app, ["config", "--file", str(source), "--target", "https://outside.test"])
    assert allowed.exit_code == 0 and json.loads(allowed.stdout)["require_scope"] is True
    assert refused.exit_code == 1 and "outside" in refused.output


def test_sri_rejects_excessive_metadata_before_hashing(tmp_path):
    from webscan.utils.integrity import supported_integrity, verify_local_integrity

    metadata = digest("sha256", b"fixture") + " " * 65_536
    assert not supported_integrity(metadata)
    with pytest.raises(ValueError, match="No parseable"):
        verify_local_integrity(tmp_path / "absent", metadata)
