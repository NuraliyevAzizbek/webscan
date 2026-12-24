"""Aggregate page reports without modifying the single-page schema."""

import json
from dataclasses import replace
from hashlib import sha256
from html import escape

from webscan.core.models import finding_identity
from webscan.core.pages import MAX_PAGES, Assessment
from webscan.core.risk import RiskItem, risk_summary
from webscan.reporting.scan_report import (
    OutputFormat,
    finding_index,
    html_document,
    html_section,
    parse_scan_report,
    render_report,
)
from webscan.utils.url_validator import normalize_url, normalized_origin


def summarize(assessment: Assessment, urls, minimum):
    groups = {}
    errors = []
    totals = {}

    def record(observation):
        report = observation.report.filtered(minimum)
        for name, seconds in observation.timings.items():
            totals[name] = totals.get(name, 0) + seconds
        errors.extend(report.errors)
        return {
            **report.metadata(),
            "finding_index": finding_index(report),
            "findings": [item.to_dict() for item in report.findings],
        }

    origin = record(assessment.origin)
    pages = []
    for page in assessment.pages:
        pages.append(record(page))
        for index, item in enumerate(page.report.filtered(minimum).findings):
            module, _, check, subject = finding_identity(item)
            key = (item.scanner_key, module, check, subject, item.status, item.severity, item.confidence)
            identity = sha256(
                json.dumps((assessment.origin.report.target, *key), ensure_ascii=True).encode()
            ).hexdigest()
            group = groups.setdefault(
                key,
                dict(
                    finding_id=identity,
                    affected_pages=[],
                    scanner_key=item.scanner_key,
                    module=module,
                    check_id=check,
                    subject=subject,
                    status=item.status,
                    severity=item.severity,
                    confidence=item.confidence,
                    occurrences=[],
                ),
            )
            if page.report.target not in group["affected_pages"]:
                group["affected_pages"].append(page.report.target)
            group["occurrences"].append(
                dict(
                    page_index=len(pages) - 1,
                    finding_index=index,
                    url=page.report.target,
                    evidence=item.evidence,
                )
            )
    skipped = urls[len(pages) :]
    if skipped:
        errors.append("Assessment interrupted before all pages were attempted.")
    stats = dict(
        requested=len(urls),
        attempted=len(pages),
        responses=sum(p["http_status"] is not None for p in pages),
        results=sum(len(p["findings"]) for p in pages),
        groups=len(groups),
        origin_results=len(origin["findings"]),
        errors=len(errors),
        duration_seconds=round(assessment.duration, 6),
    )
    risk = risk_summary(
        [
            RiskItem(g["check_id"], g["severity"].value, g["confidence"].value, g["status"].value)
            for g in groups.values()
        ]
    )
    return dict(
        format="webscan-pages-v1",
        risk_by_page_group=risk,
        origin=origin,
        pages=pages,
        unattempted=skipped,
        statistics=stats,
        module_seconds=totals,
        errors=errors,
        correlations=list(groups.values()),
    )


def summary_text(data):
    return (
        "Pages {attempted}/{requested} | HTTP responses {responses} | "
        "Results {results} in {groups} groups | Origin results {origin_results} | "
        "Errors {errors} | {duration_seconds:.3f}s"
    ).format(**data["statistics"])


def combine_pages(data):
    """Validate every child and rebuild derived fields before export or minimized import."""
    if data.get("format") != "webscan-pages-v1" or not isinstance(data.get("pages"), list):
        raise ValueError("Expected a WebScan multi-page report.")
    pending = data.get("unattempted", [])
    if not isinstance(pending, list) or not 1 <= len(data["pages"]) + len(pending) <= MAX_PAGES:
        raise ValueError("Invalid page count.")
    root = parse_scan_report(data.get("origin"))
    origin = normalized_origin(root.target)
    if root.target != origin or root.final_url or root.http_status is not None:
        raise ValueError("Expected an origin summary.")
    reports = [root, *(parse_scan_report(row) for row in data["pages"])]
    for url in pending:
        if (
            not isinstance(url, str)
            or len(url) > 65536
            or normalize_url(url) != url
            or normalized_origin(url) != origin
        ):
            raise ValueError("Invalid pending URL.")
    coverage = {}
    findings = []
    modules = []
    errors = []
    times = {}
    limits = ["Aggregate of individual observations. Findings retain page occurrences."]
    for report in reports:
        if len(report.errors) > 1000 or len(report.findings) + len(findings) > 50000:
            raise ValueError("Too many aggregate records.")
        for url in [report.target, report.final_url, *(item.target for item in report.findings)]:
            if url and (len(url) > 65536 or normalize_url(url) != url or normalized_origin(url) != origin):
                raise ValueError("Unexpected page origin.")
        if not report.target:
            raise ValueError("Missing page target.")
        modules.extend(report.modules)
        for key, value in report.module_coverage.items():
            if key in coverage and coverage[key] != value:
                coverage[key] = "PARTIAL - Different page outcomes"
            else:
                coverage[key] = value
        for key, value in report.module_seconds.items():
            times[key] = times.get(key, 0) + value
            if not times[key] < float("inf"):
                raise ValueError("Invalid cumulative module duration.")
        errors.extend(f"{report.target} {error}" for error in report.errors)
        limits.extend(report.limitations)
        if report is not root:
            limits.append(
                f"{report.target} | HTTP {report.http_status} | {report.duration_seconds}s | "
                f"HTTP time {report.http_seconds}s | {report.module_seconds}"
            )
        findings.extend(
            replace(
                item,
                target=report.target,
                evidence=(
                    f"Observed at {item.target}\n" if item.target and item.target != report.target else ""
                )
                + item.evidence,
            )
            for item in report.findings
        )
    if pending:
        errors.extend("Not attempted: " + url for url in pending)
    stats = data.get("statistics")
    duration = stats.get("duration_seconds") if isinstance(stats, dict) else None
    if type(duration) not in (int, float) or not 0 <= duration < float("inf"):
        raise ValueError("Invalid assessment duration.")
    return replace(
        root,
        modules=list(dict.fromkeys(modules)),
        errors=errors,
        findings=findings,
        module_seconds=times,
        module_coverage=coverage,
        limitations=list(dict.fromkeys(limits)),
        duration_seconds=duration,
        dataset_complete=False,
        scope=[origin],
        cancelled=any(r.cancelled for r in reports),
        source="native:pages",
    )


def render_pages(data, assessment, minimum, output):
    if output is OutputFormat.JSON:
        return json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    if output in (OutputFormat.PDF, OutputFormat.CSV):
        return render_report(
            combine_pages(data),
            output,
            portfolio={"statistics": data["statistics"], "risk_by_page_group": data["risk_by_page_group"]},
        )
    sections = [f"<h1>WebScan</h1><p>{summary_text(data)}</p>"]
    risk = data["risk_by_page_group"]
    sections.append(
        f"<p>Page groups with configuration concerns: {risk['configuration_concerns']}. "
        f"Informational groups: {risk['informational_observations']}.</p>"
    )
    for error in data["errors"]:
        sections.append(f"<p>{escape(error)}</p>")
    for url in data["unattempted"]:
        sections.append(f"<p>Not attempted: {escape(url)}</p>")
    sections.append("<h2>Repeated findings</h2>")
    for group in data["correlations"]:
        if len(group["occurrences"]) < 2:
            continue
        sections.append(f"<h3>{escape(group['check_id'])} · {escape(group['status'])}</h3>")
        for item in group["occurrences"]:
            sections.append(
                f'<p><a href="#page-{item["page_index"]}">{escape(item["url"])}</a> '
                f"{escape(item['evidence'])}</p>"
            )
    for index, obs in enumerate([assessment.origin, *assessment.pages], -1):
        label = "Origin" if index < 0 else f"Page {index + 1}"
        sections.append(f'<h2 id="page-{index}">{label} · {escape(obs.report.target)}</h2>')
        report = obs.report.filtered(minimum)
        sections.append(html_section(report, report.metadata()))
    return html_document("".join(sections))
