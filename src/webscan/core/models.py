
import re
from collections import Counter
from dataclasses import dataclass, field, fields, replace
from enum import Enum


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Status(str, Enum):
    PASS = "PASS"
    OBSERVED = "OBSERVED"
    MISSING = "MISSING"
    WARNING = "WARNING"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"


class Confidence(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


@dataclass
class Finding:
    module: str
    title: str
    severity: Severity
    status: Status
    description: str
    evidence: str
    recommendation: str
    check_id: str = ""
    target: str = ""
    confidence: Confidence = Confidence.HIGH
    reference: str = ""
    scanner_key: str = ""
    subject: str = ""

    def to_dict(self) -> dict:
        return {item.name: getattr(self, item.name) for item in fields(self)}


def canonical_rule(item: Finding) -> str:
    """Disambiguate historical IDs without changing the supplied rule identifier."""
    aliases = {
        ("HTML-010", "Cross-origin password form destination"): "HTML-014",
        ("POL-005", "Ambiguous cache freshness"): "POL-007",
        ("POL-006", "Mixed cache scope declarations"): "POL-008",
    }
    return aliases.get((item.check_id, item.title), item.check_id or item.title)


def finding_identity(item: Finding) -> tuple[str, str, str, str]:
    check_id = canonical_rule(item)
    if item.subject and re.fullmatch(r"CK-\d+-\d+", check_id):
        check_id = check_id.rsplit("-", 1)[0]
    return item.module, item.target, check_id, item.subject


def deduplicate_findings(items: list[Finding]) -> list[Finding]:
    """Keep distinct observations while collapsing repeated evidence for the same subject."""
    unique = {}
    for item in items:
        evidence = item.evidence
        if item.subject and item.scanner_key == "html":
            evidence = re.sub(r"^Line [0-9]+: ", "", evidence)
        result_key = (*finding_identity(item), item.title, item.status, item.severity, item.confidence,
                      item.description, evidence, item.recommendation, item.reference)
        unique.setdefault(result_key, item)
    return list(unique.values())


@dataclass(frozen=True)
class ScanReport:
    target: str
    final_url: str | None
    http_status: int | None
    started_at: str
    duration_seconds: float | None
    modules: list[str]
    findings: list[Finding]
    errors: list[str]
    limitations: list[str]
    module_coverage: dict[str, str] = field(default_factory=dict)
    dataset_complete: bool | None = None
    source: str | None = None
    cancelled: bool = False
    scope: list[str] = field(default_factory=list)

    http_seconds: float | None = None
    module_seconds: dict[str, float] = field(default_factory=dict)

    @property
    def severity_stats(self) -> dict[str, int]:
        counts = Counter(
            finding.severity for finding in self.findings
            if finding.status in {Status.MISSING, Status.WARNING}
        )
        return {severity.value: counts[severity] for severity in reversed(list(Severity))}

    @property
    def summary(self) -> str:
        issues = sum(self.severity_stats.values())
        return f"{len(self.findings)} results, {issues} configuration concerns, {len(self.errors)} errors."

    def filtered(self, minimum: Severity | None) -> "ScanReport":
        if minimum is None:
            return self
        order = list(Severity)
        return replace(self, dataset_complete=False, findings=[
            finding for finding in self.findings
            if order.index(finding.severity) >= order.index(minimum) or finding.status is Status.ERROR
        ])

    def metadata(self) -> dict:
        return {
            "schema_version": 1,
            "target": self.target,
            "final_url": self.final_url,
            "http_status": self.http_status,
            "http_seconds": self.http_seconds,
            "started_at": self.started_at,
            "duration_seconds": self.duration_seconds,
            "modules": self.modules,
            "severity_statistics": self.severity_stats,
            "executive_summary": self.summary,
            "errors": self.errors,
            "limitations": self.limitations,
            "module_coverage": self.module_coverage,
            "module_seconds": self.module_seconds,
            "dataset_complete": self.dataset_complete,
            "source": self.source,
            "cancelled": self.cancelled,
            "scope": self.scope,
        }


def correlate_captured_headers(report: ScanReport) -> ScanReport:
    """Join only allowlisted checks from one capture before adding imports."""
    from webscan.utils.url_validator import normalized_origin

    if not report.final_url or report.cancelled:
        return report
    origin = normalized_origin(report.final_url)
    native = {"HDR-001": "hsts", "HDR-006": "permissions", "HDR-002": "csp", "HDR-003": "framing", "HDR-004": "nosniff", "HDR-005": "referrer"}
    zap = {"ZAP-10038": "csp", "ZAP-10038-1": "csp", "ZAP-10021": "nosniff", "ZAP-10020-1": "framing"}
    grouped = {}
    for index, item in enumerate(report.findings):
        source = item.scanner_key
        if source not in report.modules or item.status not in (Status.MISSING, Status.WARNING):
            continue
        rule = None
        if source == "headers" and item.target == report.final_url:
            if item.status == Status.MISSING or item.check_id == "HDR-004":
                rule = native.get(item.check_id)
        elif source == "zap" and item.target in {origin, report.final_url} and item.status == Status.WARNING:
            if report.module_coverage.get(source, "").startswith("PARTIAL - Passive captured-response"):
                rule = zap.get(item.check_id)
        elif source == "nuclei" and item.target == report.final_url:
            if item.check_id in {"NUCLEI-webscan-url-" + name for name in native.values()}:
                rule = item.check_id.removeprefix("NUCLEI-webscan-url-")
        if rule:
            grouped.setdefault(rule, []).append((index, item))

    findings = dict(enumerate(report.findings))
    limitations = list(report.limitations)
    for rule, observations in grouped.items():
        sources = {item.scanner_key for _, item in observations}
        if len(sources) < 2 or len(sources) != len(observations):
            continue
        observations.sort(key=lambda pair: ("headers", "nuclei", "zap").index(pair[1].scanner_key))
        index, primary = observations[0]
        if rule == "nosniff" and "zap" in sources and (
            primary.status == Status.WARNING and primary.subject != "absent"
        ):
            observations = [pair for pair in observations if pair[1].scanner_key != "zap"]
            sources.remove("zap")
            if len(observations) < 2:
                continue
        for other_index, other in observations[1:]:
            provenance = (f"{other.check_id} ({other.scanner_key}, target={other.target}, "
                          f"severity={other.severity.value}, confidence={other.confidence.value}, "
                          f"status={other.status.value}): {other.title}")
            primary = replace(
                primary,
                severity=max((primary.severity, other.severity), key=list(Severity).index),
                evidence=f"{primary.evidence}\n{provenance}\n{other.evidence}",
                description=f"{primary.description}\n{other.scanner_key}: {other.description}",
                recommendation=f"{primary.recommendation}\n{other.scanner_key}: {other.recommendation}",
                reference="\n".join(dict.fromkeys(x for x in (primary.reference, other.reference) if x)),
            )
            del findings[other_index]
        findings[index] = primary
        limitations.append(f"{rule}: correlated on one capture from {', '.join(sorted(sources))}.")
    return replace(report, findings=list(findings.values()), limitations=limitations)


def link_origin_evidence(report: ScanReport) -> ScanReport:
    """Link matching observations without treating inventory as verification."""
    from webscan.utils.url_validator import normalized_origin

    origin = normalized_origin(report.target)
    protocols = {"TLSv1": "tls_1_0", "TLSv1.1": "tls_1_1", "TLSv1.2": "tls_1_2", "TLSv1.3": "tls_1_3"}
    findings = list(report.findings)
    for i, native in enumerate(findings):
        if native.scanner_key not in ("tls", "headers") or not native.target:
            continue
        if normalized_origin(native.target) != origin:
            continue
        if native.check_id == "TLS-008":
            protocol = protocols.get(native.evidence.removeprefix("Negotiated protocol: "))
            if not protocol:
                continue
            related = [f for f in findings if f.scanner_key == "sslyze" and f.target == origin
                       and f.check_id == f"SSLYZE-{protocol}_cipher_suites"]
        elif native.check_id == "HDR-007" and native.status == Status.OBSERVED:
            labels = {m.lower() for m in re.findall(r"(?:^|; )(?:Server|X-Powered-By): ([A-Za-z0-9.-]+)(?=/| |;|$)", native.evidence)}
            related = [f for f in findings if f.scanner_key == "whatweb" and f.target == origin
                       and f.check_id.removeprefix("WHATWEB-").lower() in labels]
        else:
            continue
        if related:
            links = ", ".join(f.check_id for f in related)
            findings[i] = replace(native, evidence=f"{native.evidence}\nRelated origin inventory: {links}.")
    return replace(report, findings=findings)
