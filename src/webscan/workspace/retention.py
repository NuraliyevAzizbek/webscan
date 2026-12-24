"""Project-scoped retention planning and explicitly confirmed database cleanup."""

from datetime import timedelta
from hashlib import sha256
from hmac import compare_digest
from pathlib import Path

from django.core import signing
from django.db import transaction
from django.db.models import Exists, F, OuterRef, Subquery
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .audit import record
from .backup import validate_backup
from .models import AssessmentJob, AuditEvent, FindingOccurrence, Project, Report, ReviewNotification, Scan

_PLAN_SALT = "webscan.workspace.retention.v1"
_PLAN_MAX_AGE = 900
_TERMINAL = ("FAILED", "CANCELLED", "COMPLETED")


def _cutoff(days: int):
    if type(days) is not int or not 1 <= days <= 3650:
        raise ValueError("Retention must be between 1 and 3650 days.")
    return timezone.now() - timedelta(days=days)


def _selection(project_id, cutoff):
    latest = (
        Scan.objects.filter(target_id=OuterRef("target_id"), source=OuterRef("source"))
        .order_by("-ingested_at", "-pk")
        .values("pk")[:1]
    )
    scans = Scan.objects.filter(target__project_id=project_id, ingested_at__lt=cutoff)
    jobs = AssessmentJob.objects.filter(target__project_id=project_id)
    terminal = jobs.filter(state__in=_TERMINAL, completed_at__lt=cutoff)
    retained_job = jobs.exclude(pk__in=terminal).filter(scan_id=OuterRef("pk"))
    notices = ReviewNotification.objects.filter(finding__target__project_id=project_id)
    audit = AuditEvent.objects.filter(project_id=project_id, created_at__lt=cutoff)
    referenced = ReviewNotification.objects.filter(event_id=OuterRef("pk"))
    old_scans = scans.exclude(pk=Subquery(latest))
    eligible = old_scans.filter(~Exists(retained_job))
    return {
        "scans": eligible,
        "read_notifications": notices.filter(read_at__lt=cutoff),
        "terminal_jobs": terminal,
        "audit_events": audit.filter(~Exists(referenced)).exclude(action="RETENTION_APPLIED"),
    }, {
        "latest_scan_per_target_source": scans.filter(pk=Subquery(latest)),
        "scans_linked_to_retained_jobs": old_scans.filter(Exists(retained_job)),
        "audit_referenced_by_notifications": audit.filter(Exists(referenced)),
        "retention_audit_events": audit.filter(action="RETENTION_APPLIED"),
        "unread_notifications": notices.filter(read_at__isnull=True),
        "active_jobs": jobs.filter(state__in=["PENDING", "RUNNING"]),
    }


def _summary(project_id, cutoff, selected, protected):
    scans = selected["scans"]
    return {
        "mode": "dry-run",
        "project": project_id,
        "cutoff_utc": cutoff.isoformat(),
        "candidates": {
            **{name: query.count() for name, query in selected.items()},
            "reports": Report.objects.filter(scan__in=scans).count(),
            "finding_occurrences": FindingOccurrence.objects.filter(scan__in=scans).count(),
        },
        "protected": {name: query.count() for name, query in protected.items()},
    }


def _fingerprint(selected) -> str:
    digest = sha256()
    for name, query in sorted(selected.items()):
        digest.update(name.encode("ascii") + b":")
        for pk in query.order_by("pk").values_list("pk", flat=True).iterator(chunk_size=500):
            digest.update(f"{pk},".encode("ascii"))
    return digest.hexdigest()


@transaction.atomic
def preview(project_id: int, days: int, *, confirmable: bool = False) -> dict:
    """Count eligible rows and optionally issue a short-lived local confirmation."""
    cutoff = _cutoff(days)
    selected, protected = _selection(project_id, cutoff)
    output = _summary(project_id, cutoff, selected, protected)
    if confirmable:
        owner_id = Project.objects.values_list("owner_id", flat=True).get(pk=project_id)
        output["confirmation"] = signing.dumps(
            [project_id, owner_id, cutoff.isoformat(), _fingerprint(selected)], salt=_PLAN_SALT
        )
    return output


@transaction.atomic
def apply(project_id: int, owner, token: str) -> dict:
    """Recheck the reviewed set under SQLite's writer lock and audit the deletion."""
    try:
        if not token or len(token) > 1024:
            raise ValueError
        token_project, token_owner, stamp, fingerprint = signing.loads(
            token, salt=_PLAN_SALT, max_age=_PLAN_MAX_AGE
        )
        cutoff = parse_datetime(stamp)
        if (
            token_project != project_id
            or token_owner != owner.pk
            or cutoff is None
            or not timezone.is_aware(cutoff)
        ):
            raise ValueError
    except (signing.BadSignature, ValueError, TypeError) as error:
        raise ValueError("Invalid or expired retention confirmation. Create a new plan.") from error

    project = Project.objects.filter(
        pk=project_id, owner_id=owner.pk, owner__is_active=True, owner__password=owner.password
    )
    if not project.update(name=F("name")):
        raise ValueError("Current project owner authorization is required.")

    selected, protected = _selection(project_id, cutoff)
    if not compare_digest(_fingerprint(selected), fingerprint):
        raise ValueError("Retention candidates changed. Review a new plan.")
    output = _summary(project_id, cutoff, selected, protected)
    if not any(output["candidates"].values()):
        raise ValueError("No eligible records to remove.")
    output["mode"] = "applied"
    output["deleted"] = output.pop("candidates")
    # Order preserves eligibility: scans before their jobs, audit before notifications.
    for name in ("scans", "terminal_jobs", "audit_events", "read_notifications"):
        query = selected[name]
        last = 0
        while True:
            batch = list(query.filter(pk__gt=last).order_by("pk").values_list("pk", flat=True)[:10])
            if not batch:
                break
            query.model.objects.filter(pk__in=batch).delete()
            last = batch[-1]
    record(
        "RETENTION_APPLIED",
        "project",
        project_id,
        actor=owner,
        project_id=project_id,
        details={"cutoff_utc": cutoff.isoformat(), "deleted": output["deleted"]},
    )
    return output


def preview_backups(folders: list[Path], days: int) -> list[dict]:
    """Inspect explicit backup paths, with schema/hash verification and no traversal."""
    cutoff = _cutoff(days)
    results = []
    for folder in folders:
        validate_backup(folder)
        file = folder / "workspace.sqlite3"
        results.append(
            {
                "directory": str(folder),
                "eligible_by_age": file.stat().st_mtime < cutoff.timestamp(),
                "bytes": file.stat().st_size,
            }
        )
    return results
