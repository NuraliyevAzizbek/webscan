"""Normalize findings from ZAP's Traditional JSON Report."""

import json
from html.parser import HTMLParser
from pathlib import Path

from webscan.core.models import Confidence, Finding, ScanReport, Severity, Status, deduplicate_findings
from webscan.utils.url_validator import normalized_origin
from webscan.utils.report_input import unique_report_fields

MAX_ALERTS = 50_000
REFERENCE = "https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/"
SEVERITIES = {"0": Severity.INFO, "1": Severity.LOW, "2": Severity.MEDIUM, "3": Severity.HIGH}
CONFIDENCES = {"1": Confidence.LOW, "2": Confidence.MEDIUM, "3": Confidence.HIGH, "4": Confidence.HIGH}


class _PlainText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in {"p", "li", "div", "br"}:
            self.parts.append("\n")


def _plain_text(value: str) -> str:
    parser = _PlainText()
    parser.feed(value)
    parser.close()
    return "".join(parser.parts).strip()


def load_zap_report(path: Path, *, captured_urls: set[str] | None = None) -> ScanReport:
    limit = 16 * 1024 * 1024
    try:
        if not path.is_file():
            raise ValueError("Report must be a regular file.")
        with path.open("rb") as source:
            content = source.read(limit + 1)
        if len(content) > limit:
            raise ValueError("ZAP report exceeds 16 MiB.")
        report = json.loads(content, object_pairs_hook=unique_report_fields)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("Could not read the ZAP JSON report.") from error

    if not isinstance(report, dict) or not isinstance(report.get("@version"), str) or not isinstance(report.get("site"), list):
        raise ValueError("Expected a ZAP Traditional JSON Report.")
    findings = []
    targets = []
    alert_count = 0
    try:
        for site in report["site"]:
            raw_target = site["@name"]
            if not isinstance(raw_target, str) or "://" not in raw_target:
                raise ValueError
            target = normalized_origin(raw_target)
            if not isinstance(site["alerts"], list):
                raise ValueError
            targets.append(target)
            alert_count += len(site["alerts"])
            if alert_count > MAX_ALERTS:
                raise ValueError("ZAP report exceeds the alert limit.")
            for alert in site["alerts"]:
                finding = _alert_to_finding(target, alert)
                if finding is None:
                    continue
                if captured_urls is None:
                    findings.append(finding)
                    continue
                grouped = {}
                for instance in alert.get("instances", []):
                    uri = instance.get("uri")
                    if uri not in captured_urls or normalized_origin(uri) != target:
                        raise ValueError("Unmatched ZAP instance.")
                    grouped.setdefault(uri, []).append(instance)
                if not grouped:
                    raise ValueError("No instance URL for batched alert.")
                for uri, instances in grouped.items():
                    findings.append(_alert_to_finding(uri, dict(alert, instances=instances)))
                    if len(findings) > MAX_ALERTS:
                        raise ValueError("Too many page observations.")
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise ValueError("Invalid site or alert in ZAP JSON report.") from error

    timestamp = report.get("created") or report.get("@generated") or "Unavailable"
    if not isinstance(timestamp, str):
        raise ValueError("Invalid ZAP report timestamp.")
    return ScanReport(
        target=", ".join(dict.fromkeys(targets)) or "No sites listed in source report",
        final_url=None, http_status=None, started_at=timestamp, duration_seconds=None,
        modules=["ZAP report import"], findings=deduplicate_findings(findings), errors=[],
        source="imported:zap",
        module_coverage={"zap": "IMPORTED - Alert metadata only"},
        limitations=[
            "Findings and confidence values were reported by ZAP. WebScan did not run or verify the assessment.",
            "The source timestamp is the ZAP report generation time. Scan start and duration are unavailable.",
            "Instance counts are included. Raw requests, responses, payloads and evidence excerpts are excluded.",
        ],
    )


def _alert_to_finding(target: str, alert: dict) -> Finding | None:
    confidence_code = str(alert["confidence"])
    if confidence_code == "0":
        return None
    severity = SEVERITIES[str(alert["riskcode"])]
    title = alert.get("name") or alert["alert"]
    check_id = str(alert.get("alertRef") or alert["pluginid"])
    if not isinstance(title, str) or not title.strip() or not check_id:
        raise ValueError
    instances = alert.get("instances", [])
    if not isinstance(instances, list):
        raise ValueError
    return Finding(
        module="ZAP", scanner_key="imported:zap", title=title, severity=severity,
        status=Status.OBSERVED if severity is Severity.INFO else Status.WARNING,
        description=_plain_text(alert.get("desc", "")), evidence=f"ZAP reported {len(instances)} listed instances.",
        recommendation=_plain_text(alert.get("solution", "")), check_id=f"ZAP-{check_id}",
        target=target, confidence=CONFIDENCES[confidence_code],
        reference=_plain_text(alert.get("reference", "")) or REFERENCE,
    )
