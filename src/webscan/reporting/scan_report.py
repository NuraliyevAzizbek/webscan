"""Build and export the same scan data across report formats."""

import csv
import json
import math
import os
import re
from dataclasses import fields, replace
from enum import Enum
from hashlib import sha256
from html import escape
from io import BytesIO, StringIO
from pathlib import Path
from tempfile import NamedTemporaryFile

from webscan.core.models import Confidence, Finding, ScanReport, Severity, Status, finding_identity
from webscan.core.risk import RULES, RiskItem, risk_summary
from webscan.core.standards import RULE_MAPPINGS
from webscan.utils.report_input import unique_report_fields


class OutputFormat(str, Enum):
    TERMINAL = "terminal"
    JSON = "json"
    CSV = "csv"
    HTML = "html"
    PDF = "pdf"


def load_scan_report(path: Path) -> ScanReport:
    try:
        if not path.is_file():
            raise ValueError("Report must be a regular file.")
        with path.open("rb") as source:
            content = source.read((32 * 1024 * 1024) + 1)
    except OSError as error:
        raise ValueError("Could not read the JSON report.") from error
    if len(content) > 32 * 1024 * 1024:
        raise ValueError("Report exceeds 32 MiB.")
    return decode_scan_report(content)


def decode_scan_report(content: bytes) -> ScanReport:
    try:
        data = json.loads(content, object_pairs_hook=unique_report_fields)
        if isinstance(data, dict) and data.get("format") == "webscan-pages-v1":
            from webscan.reporting.pages import combine_pages
            return replace(combine_pages(data), source="imported:webscan-pages")
        return parse_scan_report(data)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("Could not read the JSON report.") from error


def parse_scan_report(data: object) -> ScanReport:
    if (
        not isinstance(data, dict)
        or type(data.get("schema_version")) is not int
        or data["schema_version"] != 1
    ):
        raise ValueError("Expected a WebScan JSON report with schema version 1.")
    try:
        metadata = {
            field.name: data[field.name]
            for field in fields(ScanReport)
            if field.name
            not in {"http_seconds", "module_seconds", "findings", "module_coverage", "dataset_complete", "source", "cancelled", "scope"}
        }
        source = data.get("source")
        cancelled = data.get("cancelled", False)
        if (source is not None and (not isinstance(source, str) or len(source) > 64)) or type(
            cancelled
        ) is not bool:
            raise ValueError
        scope = data.get("scope", [])
        if not isinstance(scope, list) or not all(isinstance(item, str) for item in scope):
            raise ValueError
        metadata.update(source=source, cancelled=cancelled, scope=scope)
        complete = data.get("dataset_complete")
        if complete is not None and type(complete) is not bool:
            raise ValueError
        metadata["dataset_complete"] = complete
        http_seconds = data.get("http_seconds")
        if http_seconds is not None and (
            type(http_seconds) not in (int, float) or not 0 <= http_seconds < math.inf
        ):
            raise ValueError
        metadata["http_seconds"] = http_seconds
        timings = data.get("module_seconds", {})
        if not isinstance(timings, dict) or not all(
            isinstance(name, str) and type(value) in (float, int) and 0 <= value < math.inf
            for name, value in timings.items()
        ):
            raise ValueError
        metadata["module_seconds"] = timings
        coverage = data.get("module_coverage", {})
        if not isinstance(coverage, dict) or not all(isinstance(value, str) for value in coverage.values()):
            raise ValueError
        metadata["module_coverage"] = coverage
        if not all(isinstance(metadata[key], str) for key in ("target", "started_at")):
            raise ValueError
        if metadata["final_url"] is not None and not isinstance(metadata["final_url"], str):
            raise ValueError
        if metadata["http_status"] is not None and (
            type(metadata["http_status"]) is not int or not 100 <= metadata["http_status"] <= 599
        ):
            raise ValueError
        duration = metadata["duration_seconds"]
        if duration is not None and (
            type(duration) not in (int, float) or duration < 0 or not math.isfinite(duration)
        ):
            raise ValueError
        if not all(
            isinstance(metadata[key], list) and all(isinstance(item, str) for item in metadata[key])
            for key in ("modules", "errors", "limitations")
        ):
            raise ValueError
        if not isinstance(data["findings"], list) or len(data["findings"]) > 50000:
            raise ValueError
        findings = []
        for item in data["findings"]:
            if not isinstance(item, dict) or not all(isinstance(value, str) for value in item.values()):
                raise ValueError
            findings.append(
                Finding(
                    **{
                        **item,
                        "severity": Severity(item["severity"]),
                        "status": Status(item["status"]),
                        "confidence": Confidence(item["confidence"]),
                    }
                )
            )
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        raise ValueError("Invalid WebScan report data.") from error
    return ScanReport(findings=findings, **metadata)


def finding_index(report: ScanReport) -> list[dict]:
    """Derived metadata by position. Never trust an imported index."""
    rows = []
    for item in report.findings:
        identity = finding_identity(item)
        rule = identity[2]
        scanner = item.scanner_key or item.module
        key = json.dumps([scanner, *identity], ensure_ascii=True)
        refs = RULES.get(rule, ("", "", "", ()))[3]
        entry = {
            "finding_id": sha256(key.encode()).hexdigest(),
            "scanner": scanner, "rule": item.check_id, "canonical_rule": rule,
            "source": report.source, "timestamp": report.started_at,
            "affected_pages": [report.target] if report.final_url else [],
            "cwe": [f"CWE-{n}" for ref in refs for n in re.findall(r"definitions/(\d+)\.html", ref)],
            "owasp": RULE_MAPPINGS.get(rule, {}).get("owasp"),
        }
        if item.check_id == "DEP-002":
            entry["cve"] = re.findall(r"\bCVE-\d{4}-\d{4,}\b", item.evidence)
        rows.append(entry)
    return rows


def render_report(
    report: ScanReport,
    output: OutputFormat,
    *,
    comparison: list[dict] | None = None,
    portfolio: dict | None = None,
) -> str | bytes:
    metadata = _metadata(report, comparison)
    if portfolio is not None:
        metadata["portfolio"] = portfolio
    if output is OutputFormat.JSON:
        return (
            json.dumps(
                {**metadata, "finding_index": finding_index(report), "findings": [item.to_dict() for item in report.findings]},
                ensure_ascii=False,
                indent=2,
                allow_nan=False,
            )
            + "\n"
        )
    if output is OutputFormat.CSV:
        stream = StringIO(newline="")
        keys = [field.name for field in fields(Finding)]
        writer = csv.DictWriter(stream, ["record_type", "report_metadata", *keys])
        writer.writeheader()
        writer.writerow({"record_type": "scan", "report_metadata": json.dumps(metadata, ensure_ascii=False)})
        for item in report.findings:
            writer.writerow(
                {
                    "record_type": "finding",
                    **{key: _csv_value(value) for key, value in item.to_dict().items()},
                }
            )
        return stream.getvalue()
    if output is OutputFormat.HTML:
        return _render_html(report, metadata)
    if output is OutputFormat.PDF:
        return _render_pdf(report, metadata)
    raise ValueError("Terminal reports are rendered by the CLI.")


def _metadata(report: ScanReport, comparison: list[dict] | None = None) -> dict:
    risk = risk_summary(
        [
            RiskItem(finding_identity(item)[2], item.severity.value, item.confidence.value, item.status.value)
            for item in report.findings
        ]
    )
    metadata = {**report.metadata(), "risk_summary": risk}
    if report.source == "native":
        metadata["methodology"] = (
            "Single target review using the selected response, HTML and negotiated TLS checks."
        )
    elif report.source == "native:local-lab":
        metadata["methodology"] = (
            "Locally executed, scoped HTTP and negotiated TLS assessment; minimized stored evidence."
        )
    elif report.source == "native:browser-lab":
        metadata["methodology"] = "Mediated offline Chromium laboratory and captured DOM/static resources."
    elif report.source == "native:offline-html":
        metadata["methodology"] = "Static assessment of minimized HTML declarations."
    elif report.source == "workspace-portfolio":
        metadata["methodology"] = "Aggregation of stored assessments and reviewed findings."
    elif report.source and report.source.startswith("imported:"):
        metadata["methodology"] = (
            "Normalized report import. Source findings were not independently reproduced."
        )
    if comparison is not None:
        metadata["scan_comparison"] = comparison
    return metadata


def write_report(path: Path, rendered: str | bytes) -> None:
    data = rendered.encode("utf-8") if isinstance(rendered, str) else rendered
    temporary_path = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".webscan-", delete=False) as stream:
            temporary_path = Path(stream.name)
            stream.write(data)
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _csv_value(value: str) -> str:
    text = value.value if isinstance(value, Enum) else value
    return (
        "'" + text
        if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n"))
        else text
    )


def _text(value: object) -> str:
    if isinstance(value, Enum):
        return str(value.value)
    if isinstance(value, dict):
        return (
            "\n".join(
                f"{key.replace('_', ' ').title()}: " + _text(item).replace("\n", "\n  ")
                for key, item in value.items()
            )
            or "-"
        )
    if isinstance(value, (list, tuple)):
        return "\n".join(_text(item) for item in value) or "-"
    return str(value) if value is not None else "-"


def html_section(report: ScanReport, metadata: dict) -> str:
    sections = []
    for finding in report.findings:
        details = "".join(
            f"<dt>{escape(key.replace('_', ' ').title())}</dt><dd>{escape(_text(value))}</dd>"
            for key, value in finding.to_dict().items()
            if key not in {"title", "subject", "scanner_key"}
        )
        module = escape(finding.scanner_key or finding.module)
        severity = finding.severity.value
        sections.append(
            f'<article data-module="{module}" data-level="{severity}"><details>'
            f'<summary>{severity} · {module} · {escape(finding.title)} · {finding.status.value}</summary>'
            f'<dl>{details}</dl></details></article>'
        )
    if report.module_seconds:
        metadata = {**metadata, "module_seconds": "\n".join(
            f"{name}: {seconds:.6f} s" for name, seconds in report.module_seconds.items()
        )}
    metadata = "".join(
        f"<dt>{escape(key.replace('_', ' ').title())}</dt><dd>{escape(_text(value))}</dd>"
        for key, value in metadata.items()
        if key not in {"schema_version", "executive_summary"}
    )
    return (
        f"<section><h2>Executive summary</h2><p>{escape(report.summary)}</p>"
        f"<dl>{metadata}</dl></section><h2>Findings</h2>{''.join(sections)}"
    )


def _render_html(report: ScanReport, metadata: dict) -> str:
    return html_document("<h1>WebScan Report</h1>" + html_section(report, metadata))


def html_document(body: str) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1"><title>WebScan Report</title>'
        "<style>body{font:1rem/1.6 system-ui;color:#18232e;background:#f4f7f9;"
        "max-width:58rem;margin:2rem auto;padding:0 1rem;overflow-wrap:anywhere}"
        "nav{position:sticky;top:0;background:#123752;color:white;padding:1rem;border-radius:.6rem}"
        "select{padding:.35rem;max-width:100%}summary{cursor:pointer;font-weight:600}"
        "article[data-level=HIGH],article[data-level=CRITICAL]{border-left:5px solid #ab2442}"
        "@media print{nav{display:none}details:not([open])>*{display:block}}"
        "article,section{background:white;border:1px solid #d7e0e7;border-radius:.4rem;"
        "padding:1rem 1.4rem;margin-bottom:1rem}dt{font-weight:600}"
        "dd{margin:0 0 .45rem;white-space:pre-wrap}@media print{body{background:white}"
        "h2,h3{break-after:avoid}}</style></head><body>"
        '<nav><label>Severity <select id="level"><option value="">All</option></select></label> '
        '<label>Module <select id="module"><option value="">All</option></select></label> '
        '<output id="shown"></output></nav>'
        f"{body}"
        """<script>
        const rows = [...document.querySelectorAll('article[data-module]')];
        const filters = [...document.querySelectorAll('nav select')];
        function update() {
          for (const row of rows) row.hidden = filters.some(f => f.value && row.dataset[f.id] !== f.value);
          document.getElementById('shown').textContent = rows.filter(r => !r.hidden).length + ' / ' + rows.length;
        }
        for (const select of filters) {
          const values = new Set(rows.map(r => r.dataset[select.id]));
          for (const value of [...values].sort()) select.add(new Option(value, value));
          select.onchange = update;
        }
        update();
        </script></body></html>"""
    )


def _render_pdf(report: ScanReport, metadata: dict) -> bytes:
    try:
        import reportlab
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer
    except ImportError as error:
        raise ValueError("PDF export requires the optional webscan[pdf] dependencies.") from error

    fonts = Path(reportlab.__file__).parent / "fonts"
    pdfmetrics.registerFont(TTFont("WebScanSans", str(fonts / "Vera.ttf")))
    pdfmetrics.registerFont(TTFont("WebScanSansBold", str(fonts / "VeraBd.ttf")))
    styles = getSampleStyleSheet()
    title = ParagraphStyle("WebScanTitle", parent=styles["Title"], fontName="WebScanSansBold", alignment=0)
    heading = ParagraphStyle("WebScanHeading", parent=styles["Heading2"], fontName="WebScanSansBold")
    body = ParagraphStyle("WebScanBody", parent=styles["BodyText"], fontName="WebScanSans", spaceAfter=4)

    def paragraph(value: str, style: ParagraphStyle) -> Paragraph:
        printable = "".join(char if char.isprintable() or char == "\n" else " " for char in value)
        return Paragraph(escape(printable).replace("\n", "<br/>"), style)

    stream = BytesIO()
    doc = SimpleDocTemplate(
        stream, title="WebScan Report", author="WebScan", leftMargin=20 * mm, rightMargin=20 * mm
    )
    story = [
        paragraph("WebScan Report", title),
        paragraph("Executive summary", heading),
        paragraph(report.summary, body),
    ]
    for key, value in metadata.items():
        if key not in {"schema_version", "executive_summary"}:
            story.append(paragraph(f"{key.replace('_', ' ').title()}: {_text(value)}", body))
    for item in report.findings:
        block = [Spacer(1, 3 * mm), paragraph(item.title, heading)]
        for key, value in item.to_dict().items():
            if key not in {"title", "subject", "scanner_key"}:
                block.append(paragraph(f"{key.replace('_', ' ').title()}: {_text(value)}", body))
        story.append(KeepTogether(block))

    def footer(canvas, document) -> None:
        canvas.saveState()
        canvas.setFillColor(colors.white)
        canvas.rect(0, 0, *document.pagesize, fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor("#4a5864"))
        canvas.setFont("WebScanSans", 9)
        canvas.drawRightString(document.pagesize[0] - 20 * mm, 12 * mm, str(document.page))
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return stream.getvalue()
