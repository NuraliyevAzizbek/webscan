"""Validate and store a minimal, immutable snapshot of an uploaded report."""

import hashlib
import re
from dataclasses import replace
from datetime import datetime
from datetime import timezone as datetime_timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from django.conf import settings
from django.db import transaction
from django.db.models import F
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from webscan.core.models import Confidence, Finding, ScanReport, Severity, Status, finding_identity
from webscan.core.risk import RULES
from webscan.reporting.sources import REPORT_LOADERS

from .audit import record as audit_event
from .models import Evidence, FindingOccurrence, FindingRecord, Report, Scan, ScanError, ScanModule, Target
from .privacy import identity, matches_target, target_identity

MAX_IMPORT = 2 * 1024 * 1024
MAX_FINDINGS = 2000
_MODULES = {"headers", "cookies", "tls", "response-policy", "html", "dependencies"}
_OUTCOMES = {"COMPLETED", "PARTIAL", "ERROR", "NOT_APPLICABLE", "NOT_TESTED", "IMPORTED"}


def _source_time(value: str) -> datetime | None:
    try:
        time = parse_datetime(value)
        return time.astimezone(datetime_timezone.utc) if time and timezone.is_aware(time) else None
    except (ValueError, OverflowError):
        return None


_TECHNOLOGIES = {
    "nginx",
    "apache",
    "iis",
    "php",
    "wordpress",
    "cloudflare",
    "drupal",
    "joomla",
    "jquery",
    "python",
    "ruby",
}
_SERVICES = {
    "http",
    "https",
    "http-alt",
    "ssl/http",
    "ssh",
    "smtp",
    "domain",
    "imap",
    "imaps",
    "pop3",
    "pop3s",
    "ftp",
    "mysql",
    "postgresql",
    "redis",
    "smb",
    "microsoft-ds",
    "ms-wbt-server",
}


def _technology_labels(item: Finding, check: str, source: str) -> list[str]:
    if source == "whatweb":
        name = item.evidence.partition(". ")[0].removeprefix("Plugin: ").lower()
        name = "iis" if name == "microsoft-iis" else name
        return [name] if name in _TECHNOLOGIES else []
    if check == "HDR-007" and item.status is Status.OBSERVED:
        products = [value for field in item.evidence.split("; ") for _, _, value in [field.partition(": ")]]
        names = {product.split("/", 1)[0].strip().lower() for product in products}
        if "microsoft-iis" in names:
            names.add("iis")
        return sorted(names & _TECHNOLOGIES)
    return []


def _public_finding(item: Finding, target: Target, source: str) -> Finding:
    check = finding_identity(item)[2]
    known_native = re.fullmatch(r"(?:HDR|TLS|CK|POL|HTML|DEP)-[0-9]{3}", check)
    check = check if source in {"webscan", "offline-html"} and known_native else "SOURCE-RECORD"
    title, category, recommendation, refs = RULES.get(
        check,
        (
            "Imported assessment record",
            "Other",
            "Review this rule using the original report under an appropriate access policy.",
            (),
        ),
    )
    scanner_key = (
        item.scanner_key if source in {"webscan", "offline-html"} and item.scanner_key in _MODULES else source
    )
    evidence = f"Source reported {item.status.value} with {item.confidence.value} confidence."
    port = re.fullmatch(r"NMAP-(TCP|UDP|SCTP)-([0-9]{1,5})", item.check_id)
    if source == "nmap" and item.check_id == "NMAP-HOST" and item.status is Status.OBSERVED:
        check = "NMAP-HOST"
        title = "Imported host observation"
        category = "Network inventory"
        evidence = "Nmap reported a host state."
        state = re.match(r"State: (up|down|unknown)(?: \| |$)", item.evidence)
        if state:
            evidence += f" State: {state[1]}."
    if source == "nmap" and item.status is Status.OBSERVED and port and int(port[2]) <= 65535:
        check = item.check_id
        title = "Imported service observation"
        evidence = f"Nmap reported open {port[2]}/{port[1].lower()}."
        service = re.search(r"(?:^| \| )Service: ([A-Za-z0-9/-]{1,32})(?= \| |$)", item.evidence)
        if service and service[1].lower() in _SERVICES:
            evidence += f" Source service label: {service[1].lower()}."
    technology = _technology_labels(item, check, source)
    if technology:
        evidence = "Source technology labels: " + ", ".join(technology) + "."
    return Finding(
        module=scanner_key,
        target=target.origin,
        check_id=check,
        title=title,
        severity=item.severity,
        status=item.status,
        confidence=item.confidence,
        description=f"{category}. "
        + ("Offline HTML assessment." if source == "offline-html" else f"Imported {source} result."),
        evidence=evidence,
        recommendation=recommendation,
        reference=" ".join(refs),
        scanner_key=scanner_key,
        subject=identity(settings.SECRET_KEY, [source, *finding_identity(item)]),
    )


def _safe_snapshot(report: ScanReport, target: Target, source: str) -> ScanReport:
    if len(report.findings) > MAX_FINDINGS:
        raise ValueError("Workspace imports support at most 2000 findings.")
    scope = target.project.configuration.allowed_origins
    if scope and target.origin not in scope:
        raise ValueError("Target is outside the current project scope.")
    if source == "webscan":
        related = target.identity == target_identity(report.target, settings.SECRET_KEY)
    else:
        related = matches_target(report.target, target.origin, source)
    if not related or any(
        candidate and not matches_target(candidate, target.origin, source)
        for candidate in (report.final_url, *(item.target for item in report.findings))
    ):
        raise ValueError(
            "Report must describe the selected target. Multi-target or cross-origin reports are unsupported."
        )

    coverage = {}
    for key, value in report.module_coverage.items():
        if key in _MODULES:
            outcome = value.split(" - ", 1)[0]
            if outcome in _OUTCOMES:
                coverage[key] = outcome + " - Supplied report"
    if source == "offline-html":
        coverage = {
            "html": "COMPLETED - Minimized declarations assessed"
            if report.dataset_complete
            else "PARTIAL - Declaration limit reached"
        }
    elif source != "webscan":
        coverage = {source: "IMPORTED - Supplied report"}
    started_at = _source_time(report.started_at)
    return replace(
        report,
        target=target.origin,
        final_url=target.origin if report.final_url else None,
        started_at=started_at.isoformat() if started_at else "Unavailable",
        findings=[_public_finding(item, target, source) for item in report.findings],
        modules=list(coverage),
        module_seconds={k: v for k, v in report.module_seconds.items() if k in coverage},
        module_coverage=coverage,
        errors=["Imported scan error" for _ in report.errors[:200]],
        limitations=report.limitations
        if source == "offline-html"
        else [
            "Imported and unverified. Raw evidence, URL paths and queries, headers, notes and error text are omitted."
        ],
        source="native:offline-html" if source == "offline-html" else f"imported:{source}",
        scope=scope or [target.origin],
    )


def import_snapshot(
    target: Target,
    source: str,
    content: bytes,
    *,
    actor=None,
    require_explicit_scope=False,
    local_lab_mode=None,
) -> tuple[Scan, bool]:
    if not content or len(content) > MAX_IMPORT:
        raise ValueError("Workspace reports must be between 1 byte and 2 MiB.")
    if source not in REPORT_LOADERS:
        raise ValueError("Unsupported report source.")
    allowed_lab_sources = {
        "http": "webscan",
        "browser": "webscan",
        "tls": "sslyze",
    }

    if local_lab_mode is not None:
        if (
            not require_explicit_scope
            or local_lab_mode not in allowed_lab_sources
            or source != allowed_lab_sources[local_lab_mode]
        ):
            raise ValueError("Invalid internal laboratory provenance.")

        if local_lab_mode == "tls":
            from webscan.core.lab import lab_origin

            origin = lab_origin(target.origin)

            if not origin.startswith("https://"):
                raise ValueError("TLS laboratory requires an HTTPS origin.")
    components = [source, hashlib.sha256(content).hexdigest()]
    if local_lab_mode is not None:
        components.append(local_lab_mode)
    mark = identity(settings.SECRET_KEY, components)
    # Takroriy import ham tranzaksiya ichida qayta avtorizatsiyadan o‘tadi.
    try:
        with TemporaryDirectory(prefix="webscan-import-") as directory:
            path = Path(directory) / "input"
            path.write_bytes(content)
            report = REPORT_LOADERS[source](path)
            if local_lab_mode and report.source == "imported:webscan-pages":
                raise ValueError("A supplied page list is not laboratory evidence.")
            snapshot = _safe_snapshot(report, target, source)
            if local_lab_mode == "tls":
                snapshot = replace(
                    snapshot,
                    source="native:sslyze-lab",
                    limitations=[
                        "SSLyze was executed against the explicitly scoped local HTTPS laboratory.",
                        "Results were normalized from SSLyze output and were not independently reproduced.",
                        "Raw certificates and trust paths are omitted.",
                    ],
                    module_coverage={"sslyze": "IMPORTED - Local TLS laboratory evidence"},
                    findings=[
                        replace(
                            item,
                            description=item.description.replace(
                                "Imported sslyze result.",
                                "Locally assessed SSLyze evidence.",
                            ),
                        )
                        for item in snapshot.findings
                    ],
                )

            elif local_lab_mode is not None:
                snapshot = replace(
                    snapshot,
                    source="native:local-lab" if local_lab_mode == "http" else "native:browser-lab",
                    limitations=[
                        "Locally executed assessment. Raw response data, credentials and paths omitted.",
                        "Only the explicitly scoped root response and negotiated TLS were assessed."
                        if local_lab_mode == "http"
                        else "Mediated offline Chromium; bounded local GET evidence only, no full browser enforcement verification.",
                    ],
                    module_coverage={
                        key: value.replace("Supplied report", "Local lab evidence")
                        for key, value in snapshot.module_coverage.items()
                    },
                    findings=[
                        replace(
                            item,
                            description=item.description.replace(
                                "Imported webscan result.", "Locally assessed evidence."
                            ),
                        )
                        for item in snapshot.findings
                    ],
                )
    except (ValueError, UnicodeError, OSError, RecursionError) as error:
        raise ValueError(
            "Report is malformed, exceeds supported limits, or does not match the selected target."
        ) from error
    return store_snapshot(
        target, source, mark, snapshot, actor=actor, require_explicit_scope=require_explicit_scope
    )


@transaction.atomic
def store_snapshot(
    target: Target, source: str, mark: str, snapshot: ScanReport, *, actor=None, require_explicit_scope=False
) -> tuple[Scan, bool]:
    # SQLite writes are serialized. Lock before reading existing review records.
    if not Target.objects.filter(pk=target.pk).update(identity=F("identity")):
        raise ValueError("Target is unavailable.")
    if actor is not None:
        from django.contrib.auth import get_user_model

        from .access import ANALYZE, projects_for

        if (
            not get_user_model().objects.filter(pk=actor.pk, is_active=True).exists()
            or not projects_for(actor, ANALYZE).filter(pk=target.project_id).exists()
        ):
            raise ValueError("Target is unavailable for this account.")
    scope = Target.objects.values_list("project__configuration__allowed_origins", flat=True).get(pk=target.pk)
    if (require_explicit_scope and target.origin not in scope) or (scope and target.origin not in scope):
        raise ValueError("Target is outside the current project scope.")
    snapshot = replace(snapshot, scope=scope or [target.origin])
    started_at = _source_time(snapshot.started_at)
    scan, created = Scan.objects.get_or_create(
        target=target,
        identity=mark,
        defaults={
            "source": source,
            "started_at": started_at,
            "duration_seconds": snapshot.duration_seconds,
            "http_status": snapshot.http_status,
        },
    )
    if not created:
        return scan, False
    ScanModule.objects.bulk_create(
        [
            ScanModule(scan=scan, key=key, outcome=value.split(" - ", 1)[0])
            for key, value in snapshot.module_coverage.items()
        ]
    )
    ScanError.objects.bulk_create(
        [
            ScanError(scan=scan, ordinal=index, code="IMPORTED_SCAN_ERROR")
            for index, _ in enumerate(snapshot.errors, 1)
        ]
    )
    # Retain the strongest concern per reviewed identity in this snapshot.
    concerns: dict[str, Finding] = {}
    order = list(Severity)
    for item in snapshot.findings:
        if item.status not in {Status.WARNING, Status.MISSING}:
            continue
        prior = concerns.get(item.subject)
        if prior is None or (order.index(item.severity), list(Confidence).index(item.confidence)) > (
            order.index(prior.severity),
            list(Confidence).index(prior.confidence),
        ):
            concerns[item.subject] = item
    keys = list(concerns)
    stored = {
        record.identity: record
        for offset in range(0, len(keys), 500)
        for record in FindingRecord.objects.filter(target=target, identity__in=keys[offset : offset + 500])
    }
    new_records, updated_records, reopened = [], [], []
    now = timezone.now()
    for item in concerns.values():
        record = stored.get(item.subject)
        if record is None:
            record = FindingRecord(
                target=target,
                identity=item.subject,
                source=source,
                check_id=item.check_id,
                module=item.module,
                title=item.title,
                severity=item.severity.value,
                confidence=item.confidence.value,
                source_observed_at=started_at,
            )
            stored[item.subject] = record
            new_records.append(record)
            continue
        if (
            record.state == FindingRecord.State.RESOLVED
            and started_at
            and record.reviewed_at
            and started_at > record.reviewed_at
        ):
            record.state = FindingRecord.State.REOPENED
            reopened.append(record)
        if record.source_observed_at is None or (started_at and started_at >= record.source_observed_at):
            record.severity, record.confidence = item.severity.value, item.confidence.value
            record.source_observed_at = started_at
        record.last_seen = now
        updated_records.append(record)
    FindingRecord.objects.bulk_create(new_records)
    FindingRecord.objects.bulk_update(
        updated_records, ["state", "severity", "confidence", "source_observed_at", "last_seen"]
    )
    for row in reopened:
        audit_event(
            "FINDING_REOPENED",
            "finding",
            row.pk,
            actor=actor,
            project_id=target.project_id,
            details={"before": "RESOLVED", "after": "REOPENED"},
        )
    occurrences = [
        FindingOccurrence(
            finding=stored[item.subject],
            scan=scan,
            severity=item.severity.value,
            confidence=item.confidence.value,
            status=item.status.value,
        )
        for item in concerns.values()
    ]
    FindingOccurrence.objects.bulk_create(occurrences)
    Evidence.objects.bulk_create(
        [
            Evidence(
                occurrence=item, statement=f"Source reported {item.status} with {item.confidence} confidence."
            )
            for item in occurrences
        ]
    )
    Report.objects.create(
        scan=scan,
        document=snapshot.metadata()
        | {
            "findings": [item.to_dict() for item in snapshot.findings],
        },
    )
    if source != "offline-html":
        audit_event(
            "REPORT_IMPORTED",
            "scan",
            scan.pk,
            actor=actor,
            project_id=target.project_id,
            details={"source": source, "findings": len(snapshot.findings)},
        )
    return scan, True
