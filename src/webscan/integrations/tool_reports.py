"""Normalize selected fields from existing external scanner reports offline."""

import csv
import json
import re
from dataclasses import dataclass, field
from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path
from urllib.parse import urlsplit

from webscan.core.models import Confidence, Finding, ScanReport, Severity, Status, deduplicate_findings
from webscan.utils.url_validator import normalized_origin
from webscan.utils.report_input import unique_report_fields

MAX_BYTES = 16 * 1024 * 1024
MAX_OBSERVATIONS = 50_000
REFERENCES = {
    "Nikto": "https://github.com/sullo/nikto/wiki/Export-Formats",
    "Nuclei": "https://github.com/projectdiscovery/nuclei",
    "SSLyze": "https://github.com/nabla-c0d3/sslyze/blob/release/json_output_schema.json",
    "WhatWeb": "https://github.com/urbanadventurer/WhatWeb",
    "SQLMap": "https://github.com/sqlmapproject/sqlmap/wiki/usage",
}


def _read(path: Path) -> bytes:
    if not path.is_file():
        raise ValueError("Report must be a regular file.")
    with path.open("rb") as source:
        content = source.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise ValueError("External report exceeds 16 MiB.")
    return content


def _objects(items: object) -> list[dict]:
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise ValueError("Expected an array of report objects.")
    return items


def _identifier(value: object) -> str:
    if type(value) not in (str, int) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", str(value)):
        raise ValueError("Invalid check identifier.")
    return str(value)


def _origin(value: object) -> str:
    if not isinstance(value, str) or urlsplit(value).scheme not in {"http", "https"}:
        raise ValueError("Expected an HTTP(S) target URL.")
    return normalized_origin(value)


def _endpoint(host: object, port: object) -> str:
    if not isinstance(host, str) or any(char in host for char in "/?#@"):
        raise ValueError("Invalid report hostname.")
    if type(port) not in (int, str) or not re.fullmatch(r"[0-9]{1,5}", str(port)):
        raise ValueError("Invalid report port.")
    if not 1 <= int(port) <= 65535:
        raise ValueError("Invalid report port.")
    authority = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{authority}:{int(port)}"


def _label(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Invalid or missing report label.")
    return " ".join(value.split())[:256]


@dataclass
class _ImportedReport:
    tool: str
    findings: list[Finding] = field(default_factory=list)
    targets: set[str] = field(default_factory=set)
    errors: list[str] = field(default_factory=list)
    coverage: dict[str, str] = field(default_factory=dict)

    def record(
        self, target: str, key: str, title: str, evidence: str,
        severity: Severity = Severity.INFO, confidence: Confidence = Confidence.MEDIUM,
        *, subject: str = "",
    ) -> None:
        if len(self.findings) >= MAX_OBSERVATIONS:
            raise ValueError("External report exceeds the observation limit.")
        self.findings.append(Finding(
            module=self.tool, title=title, severity=severity, scanner_key=f"imported:{self.tool.lower()}",
            status=Status.OBSERVED if severity is Severity.INFO else Status.WARNING,
            description=f"Reported by {self.tool} in the supplied file.", evidence=evidence,
            recommendation="Review the original evidence and validate applicability.",
            check_id=f"{self.tool.upper()}-{key}", target=target,
            confidence=confidence, reference=REFERENCES[self.tool],
            subject=subject,
        ))

    def finish(self, coverage_limit: str, timestamp: str = "Unavailable") -> ScanReport:
        unique = deduplicate_findings(self.findings)
        return ScanReport(
            target=", ".join(sorted(self.targets)) or "Unavailable", final_url=None, http_status=None,
            started_at=timestamp, duration_seconds=None, modules=[f"{self.tool} report import"],
            findings=unique, errors=self.errors,
            limitations=[
                "This report contains imported evidence. WebScan did not execute or independently verify the source tool.",
                coverage_limit,
            ],
            source=f"imported:{self.tool.lower()}",
            module_coverage={self.tool.lower(): "IMPORTED - Source report fields only", **self.coverage},
        )


def load_nuclei_report(path: Path) -> ScanReport:
    """Import HTTP findings in Nuclei JSON Lines export format."""
    source = _ImportedReport("Nuclei")
    severities = {severity.value.lower(): severity for severity in Severity}
    severities["unknown"] = Severity.INFO
    for number, line in enumerate(BytesIO(_read(path)), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line, object_pairs_hook=unique_report_fields)
            if not isinstance(event, dict) or not isinstance(event.get("type"), str):
                raise ValueError("Invalid event.")
            if event["type"] != "http" or event.get("matcher-status") is False:
                continue
            info = event["info"]
            severity = severities[info["severity"]]
            target = _origin(event.get("url") or event.get("host") or event.get("matched-at"))
            key = _identifier(event["template-id"])
            source.targets.add(target)
            source.record(
                target, key, _label(info["name"]), f"Nuclei template ID: {key}.",
                severity=severity, confidence=Confidence.MEDIUM,
            )
        except (UnicodeError, ValueError, KeyError, TypeError, RecursionError) as error:
            raise ValueError(f"Invalid Nuclei JSONL record at line {number}.") from error
    return source.finish("HTTP findings only. Request, response, extraction and payload fields are excluded. An empty export does not establish that a target was tested.")


def load_nikto_report(path: Path) -> ScanReport:
    """Import host-level checks in the current Nikto multi-host JSON format."""
    source = _ImportedReport("Nikto")
    try:
        payload = json.loads(_read(path), object_pairs_hook=unique_report_fields)
        hosts = [payload] if isinstance(payload, dict) and "vulnerabilities" in payload else payload
        for host in _objects(hosts):
            endpoint = _endpoint(host["host"], host["port"])
            _origin(f"http://{endpoint}")
            source.targets.add(endpoint)
            for item in _objects(host["vulnerabilities"]):
                key = _identifier(item["id"])
                message = _label(item["msg"])
                # Nikto JSON has no per-item severity field.
                refs = item.get("references", [])
                if isinstance(refs, str):
                    refs = [refs]
                if not isinstance(refs, list) or not all(isinstance(v, str) for v in refs):
                    raise ValueError("Invalid references.")
                codes = sorted(set(re.findall(r"\b(?:CVE-\d{4}-\d{4,}|CWE-\d{1,6})\b", " ".join(refs))))[:20]
                if codes:
                    message += " Source references: " + ", ".join(codes)
                source.record(endpoint, key, "Nikto check", message)
    except (UnicodeError, ValueError, KeyError, TypeError, RecursionError) as error:
        raise ValueError("Invalid Nikto multi-host JSON report.") from error
    return source.finish("Nikto records are informational because the source format has no per-item severity. Raw URLs and requests are excluded.")


def load_whatweb_report(path: Path) -> ScanReport:
    """Import technology signatures in a WhatWeb JSON array."""
    source = _ImportedReport("WhatWeb")
    technologies = {
        "apache", "cloudflare", "drupal", "httpserver", "iis", "jquery", "joomla",
        "microsoft-iis", "nginx", "php", "python", "ruby", "wordpress", "x-powered-by",
    }
    try:
        for record in _objects(json.loads(_read(path), object_pairs_hook=unique_report_fields)):
            if not record:
                # Some older exports append an empty object.
                continue
            target = _origin(record["target"])
            plugins = record["plugins"]
            if not isinstance(plugins, dict):
                raise ValueError("Invalid plugin map.")
            source.targets.add(target)
            for name, plugin in plugins.items():
                if name.lower() not in technologies:
                    continue
                if not isinstance(plugin, dict):
                    raise ValueError("Invalid signature.")
                fields = [f"Plugin: {name}"]
                for field_name in ("version", "string"):
                    values = plugin.get(field_name, [])
                    if not isinstance(values, list):
                        raise ValueError("Invalid plugin value.")
                    labels = [_label(str(value) if type(value) is int else value) for value in values[:5] if value]
                    if labels:
                        fields.append(f"{field_name.title()}: {', '.join(labels)}")
                source.record(target, name, "Reported technology signature", ". ".join(fields))
    except (UnicodeError, ValueError, KeyError, TypeError, RecursionError) as error:
        raise ValueError("Invalid WhatWeb JSON report.") from error
    return source.finish("Recognized technology plugins only. Product names and versions are external signatures.")


def load_sslyze_report(path: Path) -> ScanReport:
    """Import protocol and cipher-count outcomes from SSLyze JSON."""
    source = _ImportedReport("SSLyze")
    protocols = {
        "ssl_2_0_cipher_suites": "SSL 2.0", "ssl_3_0_cipher_suites": "SSL 3.0",
        "tls_1_0_cipher_suites": "TLS 1.0", "tls_1_1_cipher_suites": "TLS 1.1",
        "tls_1_2_cipher_suites": "TLS 1.2", "tls_1_3_cipher_suites": "TLS 1.3",
    }
    try:
        report = json.loads(_read(path), object_pairs_hook=unique_report_fields)
        invalid_count = len(_objects(report.get("invalid_server_strings", [])))
        if invalid_count:
            source.errors.append(f"SSLyze rejected {invalid_count} source targets.")
        for host in _objects(report["server_scan_results"]):
            location = host["server_location"]
            endpoint = _endpoint(location["hostname"], location["port"])
            _origin(f"https://{endpoint}")
            source.targets.add(endpoint)
            if host["scan_status"] != "COMPLETED":
                source.errors.append(f"{endpoint}: SSLyze did not complete the assessment.")
                source.coverage[endpoint] = "NOT_TESTED - The source assessment did not complete"
                continue
            results = host["scan_result"]
            if not isinstance(results, dict):
                raise ValueError("Missing scan results.")
            for key, label in protocols.items():
                attempt = results.get(key, {})
                status = attempt.get("status")
                coverage_key = f"{endpoint} {label}"
                if status != "COMPLETED":
                    if status == "ERROR":
                        source.errors.append(f"{coverage_key}: SSLyze reported a check error.")
                        source.coverage[coverage_key] = "ERROR - Source check failed"
                    elif status in {None, "NOT_SCHEDULED"}:
                        source.coverage[coverage_key] = "NOT_TESTED - No completed source check"
                    else:
                        raise ValueError("Invalid protocol check status.")
                    continue
                result = attempt["result"]
                supported = result["is_tls_version_supported"]
                accepted = _objects(result["accepted_cipher_suites"])
                if type(supported) is not bool or supported != bool(accepted):
                    raise ValueError("Invalid protocol support result.")
                source.coverage[coverage_key] = "IMPORTED - Source check completed"
                source.record(
                    endpoint, key, f"{label} protocol observation",
                    f"SSLyze reported {len(accepted)} accepted suites for {label}.",
                    severity=Severity.MEDIUM if supported and label not in {"TLS 1.2", "TLS 1.3"} else Severity.INFO,
                    confidence=Confidence.HIGH,
                )
            cert = results.get("certificate_info")
            if cert is not None:
                if not isinstance(cert, dict):
                    raise ValueError("Invalid certificate scan attempt.")
                coverage_key = f"{endpoint} certificate deployments"
                if cert.get("status") == "COMPLETED":
                    deployments = _objects(cert["result"]["certificate_deployments"])
                    if len(deployments) > 100:
                        raise ValueError("Certificate deployment limit exceeded.")
                    source.coverage[coverage_key] = "IMPORTED - Source reported deployments"
                    source.record(endpoint, "certificate_info", "Certificate deployment inventory",
                                  f"SSLyze reported {len(deployments)} certificate deployment(s).",
                                  confidence=Confidence.HIGH)
                elif cert.get("status") == "ERROR":
                    source.coverage[coverage_key] = "ERROR - Source check failed"
                    source.errors.append("SSLyze certificate inventory failed.")
                elif cert.get("status") == "NOT_SCHEDULED":
                    source.coverage[coverage_key] = "NOT_TESTED - Source check not scheduled"
                else:
                    raise ValueError("Invalid certificate scan status.")
        timestamp = _label(report.get("date_scans_started", "Unavailable"))
    except (UnicodeError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        raise ValueError("Invalid SSLyze JSON report.") from error
    return source.finish("Protocol/suite and optional certificate deployment counts. Raw certificates and trust paths are not imported.", timestamp)


def load_sqlmap_report(path: Path) -> ScanReport:
    """Import SQLMap's comma-delimited multi-target results as unverified observations."""
    source = _ImportedReport("SQLMap")
    try:
        content = _read(path).decode("utf-8-sig")
        reader = csv.reader(StringIO(content, newline=""), strict=True)
        if next(reader, None) != ["Target URL", "Place", "Parameter", "Technique(s)", "Note(s)"]:
            raise ValueError("Expected the standard SQLMap results CSV header.")
        for row in reader:
            if not row:
                continue
            if len(row) != 5:
                raise ValueError(f"Invalid SQLMap CSV record at line {reader.line_num}.")
            target, place, parameter, techniques, notes = row
            origin = _origin(target)
            source.targets.add(origin)
            if not place or not parameter:
                continue
            possible_false_positive = bool(re.search(r"false[\s-]+positive|unexploitable", notes, re.IGNORECASE))
            if not techniques.strip() and not possible_false_positive:
                continue
            if possible_false_positive:
                evidence = "The source marked the record as possibly false positive or unexploitable."
            else:
                evidence = "The source recorded one or more technique codes for a request input."
            subject = sha256(json.dumps([target, place, parameter]).encode("utf-8")).hexdigest()
            source.record(origin, "RESULT", "Source SQLMap observation", evidence,
                          confidence=Confidence.LOW, subject=subject)
    except (UnicodeError, csv.Error) as error:
        raise ValueError("Invalid SQLMap results CSV.") from error
    return source.finish(
        "SQLMap results CSV may contain false positives. Only the target origin and observation state are exported. "
        "URLs with parameter values, notes and technique codes remain in the source file."
    )
