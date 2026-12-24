import csv
import json
from io import StringIO

import pytest

from webscan.core.models import Confidence, Finding, Severity, Status
from webscan.reporting.scan_report import OutputFormat, ScanReport, load_scan_report, render_report, write_report


@pytest.fixture
def report():
    return ScanReport(
        target="https://example.test/", final_url="https://example.test/", http_status=200,
        started_at="2026-01-01T12:00:00+00:00", duration_seconds=0.5,
        modules=["fixture"], errors=["A check could not complete."],
        limitations=["Fixture represents a single response."],
        findings=[Finding(
            module="fixture", title="<script>fixture</script>", severity=Severity.LOW,
            status=Status.WARNING, description="Plain description", evidence="=formula",
            recommendation="Review settings.", check_id="F-000", target="https://example.test/",
            confidence=Confidence.MEDIUM, reference="https://example.test/reference",
        )],
    )


def test_report_round_trips_and_is_escaped(report, tmp_path):
    path = tmp_path / "report.json"
    write_report(path, render_report(report, OutputFormat.JSON))
    assert load_scan_report(path) == report
    html = render_report(report, OutputFormat.HTML)
    assert "<script>fixture" not in html
    assert "&lt;script&gt;fixture&lt;/script&gt;" in html
    csv_rows = list(csv.DictReader(StringIO(render_report(report, OutputFormat.CSV))))
    assert json.loads(csv_rows[0]["report_metadata"])["severity_statistics"]["LOW"] == 1
    assert csv_rows[1]["evidence"] == "'=formula"
    assert report.filtered(Severity.MEDIUM).findings == []
    assert report.filtered(Severity.MEDIUM).errors == report.errors


def test_rejects_invalid_imported_reports(tmp_path):
    path = tmp_path / "report.json"
    path.write_text('{"schema_version": 1, "findings": []}')
    with pytest.raises(ValueError, match="Invalid WebScan report"):
        load_scan_report(path)


def test_pdf_export(report):
    pytest.importorskip("reportlab")
    pdf = render_report(report, OutputFormat.PDF)
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")


def test_legacy_report_without_module_coverage_loads(report, tmp_path):
    data = json.loads(render_report(report, OutputFormat.JSON))
    del data["module_coverage"]
    path = tmp_path / "old.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert load_scan_report(path) == report


def test_risk_excludes_informational_observations(report):
    from dataclasses import replace
    from webscan.core.models import Status

    base = report.findings[0]
    data = replace(report, findings=[
        replace(base, check_id="HDR-008"),
        replace(base, check_id="HDR-010", status=Status.OBSERVED),
    ])
    risk = json.loads(render_report(data, OutputFormat.JSON))["risk_summary"]
    assert risk["configuration_concerns"] == 1
    assert risk["informational_observations"] == 1
    assert "https://cwe.mitre.org/data/definitions/209.html" in risk["related_standards"]
