
"""Combined JSON and HTML reports for unified laboratory runs."""

import json

from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path


MAX_REPORT_BYTES = 16 * 1024 * 1024

EXPECTED_MODULES = {
    "nmap",
    "sslyze",
    "playwright",
    "zap",
    "nuclei",
    "nikto",
    "sqlmap",
    "whatweb",
    "dependencies",
}


def read_json(path):

    if path.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError(f"File is too large: {path.name}")

    payload = json.loads(
        path.read_text(encoding="utf-8")
    )

    if not isinstance(payload, dict):
        raise ValueError(f"Invalid JSON: {path.name}")

    return payload


def html_text(value):

    if value is None:
        return "-"

    if isinstance(value, (dict, list)):
        value = json.dumps(
            value,
            ensure_ascii=False,
        )

    return escape(str(value))


def render_html(report):

    sections = []

    for module in report["modules"]:

        data = module["report"] or {}
        rows = []

        for finding in data.get("findings", []):

            values = [
                finding.get("check_id"),
                finding.get("title"),
                finding.get("target") or data.get("target"),
                finding.get("status"),
                finding.get("severity"),
                finding.get("confidence"),
                finding.get("evidence"),
                finding.get("recommendation"),
            ]

            rows.append(
                "<tr>"
                + "".join(
                    f"<td>{html_text(value)}</td>"
                    for value in values
                )
                + "</tr>"
            )

        sections.append(f"""
        <section>
            <h2>{html_text(module["module"]).upper()}</h2>

            <p>Status: {html_text(module["status"])}</p>

            <p>Source: {html_text(data.get("source"))}</p>

            <p>Target: {html_text(data.get("target"))}</p>

            <p>Duration:
                {html_text(module["duration_seconds"])} s
            </p>

            <p>Coverage:
                {html_text(data.get("module_coverage"))}
            </p>

            <p>Errors:
                {html_text(data.get("errors", []))}
                {html_text(module.get("error"))}
            </p>

            <div class="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Check</th>
                            <th>Target</th>
                            <th>Status</th>
                            <th>Severity</th>
                            <th>Confidence</th>
                            <th>Evidence</th>
                            <th>Recommendation</th>
                        </tr>
                    </thead>
                    <tbody>
                        {"".join(rows)}
                    </tbody>
                </table>
            </div>

            <h3>Limitations</h3>
            <p>{html_text(data.get("limitations", []))}</p>
        </section>
        """)

    summary = report["summary"]

    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<title>WebScan Unified Security Report</title>
<style>
* { box-sizing: border-box; }
body {
    background: #f1f5f9;
    color: #172033;
    font-family: Arial, sans-serif;
    margin: 0;
    padding: 24px;
    line-height: 1.5;
}
header, section {
    background: white;
    border: 1px solid #dbe3ec;
    border-radius: 10px;
    padding: 22px;
    margin-bottom: 20px;
}
header { border-top: 5px solid #2563eb; }
h1, h2, h3 { margin-top: 0; }
p { overflow-wrap: anywhere; }
.table-wrapper { overflow-x: auto; }
table {
    border-collapse: collapse;
    width: 100%;
    font-size: 13px;
}
th, td {
    border: 1px solid #dbe3ec;
    padding: 10px;
    text-align: left;
    vertical-align: top;
    overflow-wrap: anywhere;
}
th { background: #e2e8f0; }
tr:nth-child(even) { background: #f8fafc; }
@media print {
    body { background: white; padding: 0; }
    section { border-radius: 0; }
}
</style>
</head>
<body>
""" + f"""
<header>
    <h1>WebScan Unified Security Report</h1>

    <p>Generated: {html_text(report["generated_at"])}</p>
    <p>Execution status: {html_text(report["status"])}</p>
    <p>Scope: {html_text(report["scope"])}</p>

    <h2>Executive Summary</h2>

    <p>Modules: {summary["total_modules"]}</p>
    <p>Completed: {summary["completed_modules"]}</p>
    <p>Incomplete: {summary["incomplete_modules"]}</p>
    <p>Total result records: {summary["total_records"]}</p>

    <p>Status distribution:
        {html_text(summary["status_distribution"])}
    </p>

    <p>Severity distribution of all records:
        {html_text(summary["severity_distribution"])}
    </p>

    <p>Execution duration:
        {html_text(report["duration_seconds"])} s
    </p>

    <p><strong>Scope limitations:</strong>
        This report covers registered local laboratories.
        Successful execution does not establish security.
        Observations are not necessarily vulnerabilities.
        Dependency inventory represents the audit runtime,
        not a verified remote deployment.
        Severity is preserved from each source report.
    </p>
</header>

{"".join(sections)}

</body>
</html>
"""


def generate_unified_report(manifest_path):

    manifest_path = Path(manifest_path).resolve()

    manifest = read_json(manifest_path)

    if manifest.get("engine") != "webscan-unified-lab":
        raise ValueError("Invalid unified scan manifest.")

    entries = manifest.get("results")

    if not isinstance(entries, list):
        raise ValueError("Invalid manifest results.")

    run_dir = manifest_path.parent

    modules = []
    seen = set()

    status_counts = Counter()
    severity_counts = Counter()

    total_records = 0
    completed = 0

    for entry in entries:

        name = entry["module"]

        if name not in EXPECTED_MODULES or name in seen:
            raise ValueError("Invalid or duplicate module.")

        seen.add(name)

        data = None

        if entry.get("report"):

            expected_name = f"{name}.json"

            if entry["report"] != expected_name:
                raise ValueError("Invalid report filename.")

            report_path = run_dir / expected_name

            if report_path.resolve().parent != run_dir:
                raise ValueError("Report outside run directory.")

            data = read_json(report_path)

            findings = data.get("findings")

            if not isinstance(findings, list):
                raise ValueError("Invalid findings structure.")

            for finding in findings:

                if not isinstance(finding, dict):
                    raise ValueError("Invalid finding.")

                status_counts[
                    str(finding.get("status", "UNKNOWN")).upper()
                ] += 1

                severity_counts[
                    str(finding.get("severity", "UNKNOWN")).upper()
                ] += 1

            total_records += len(findings)

        if (
            entry["status"] == "REPORT_CREATED"
            and data is not None
        ):
            completed += 1

        modules.append({
            "module": name,
            "status": entry["status"],
            "duration_seconds": entry.get("duration_seconds"),
            "error": entry.get("error"),
            "report": data,
        })

    # Preserve modules absent from interrupted runs.
    for name in sorted(EXPECTED_MODULES - seen):

        modules.append({
            "module": name,
            "status": "NOT_EXECUTED",
            "duration_seconds": None,
            "error": None,
            "report": None,
        })

    report = {
        "report_type": "webscan-unified-report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": (
            "REPORTS_CREATED"
            if completed == len(EXPECTED_MODULES)
            else "PARTIAL"
        ),
        "started_at": manifest.get("started_at"),
        "finished_at": manifest.get("finished_at"),
        "duration_seconds": manifest.get("duration_seconds"),
        "scope": manifest.get("scope", []),
        "dataset_complete": False,
        "summary": {
            "total_modules": len(EXPECTED_MODULES),
            "completed_modules": completed,
            "incomplete_modules": len(EXPECTED_MODULES) - completed,
            "total_records": total_records,
            "status_distribution": dict(status_counts),
            "severity_distribution": dict(severity_counts),
        },
        "modules": modules,
    }

    json_path = run_dir / "unified-report.json"
    html_path = run_dir / "unified-report.html"

    json_path.write_text(
        json.dumps(
            report,
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    html_path.write_text(
        render_html(report),
        encoding="utf-8",
    )

    return json_path, html_path, report

