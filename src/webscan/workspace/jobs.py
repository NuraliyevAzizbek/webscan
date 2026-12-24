"""SQLite queue for offline jobs. Worker subprocesses never perform target I/O."""

import json
import os
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import timedelta
from time import monotonic

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import F
from django.utils import timezone

from webscan.reporting.scan_report import decode_scan_report

from .access import ANALYZE, projects_for
from .audit import record
from .declarations import minimize_capture
from .models import AssessmentJob, Target
from .privacy import identity
from .services import _safe_snapshot, store_snapshot

State = AssessmentJob.State
MAX_QUEUED = 20


def enqueue(target, actor, content, timeout, *, profile: str | None = None):
    declarations, truncated = minimize_capture(content, target.origin, settings.SECRET_KEY)
    return _enqueue(target, actor, declarations, truncated, timeout, profile)


@transaction.atomic
def _enqueue(target, actor, declarations, truncated, timeout, profile):
    # Acquire SQLite's writer lock before reading scope, membership or capacity.
    permitted = Target.objects.filter(pk=target.pk, project_id__in=projects_for(actor, ANALYZE).values("pk"))
    if not permitted.update(identity=F("identity")):
        raise ValueError("Target is unavailable for this account.")
    target = permitted.select_related("project__configuration").get()
    config = target.project.configuration
    if profile is not None and profile not in config.assessment_profiles:
        raise ValueError("Unknown assessment profile for this project.")
    timeout = config.assessment_profiles[profile] if profile is not None else timeout
    scope = target.project.configuration.allowed_origins
    if scope and target.origin not in scope:
        raise ValueError("Target is outside the current project scope.")
    if (
        AssessmentJob.objects.filter(
            target__project=target.project, state__in=[State.PENDING, State.RUNNING]
        ).count()
        >= MAX_QUEUED
    ):
        raise ValueError("This project already has 20 pending or running jobs.")
    try:
        job = AssessmentJob.objects.create(
            target=target,
            requested_by=actor,
            declarations=declarations,
            truncated=truncated,
            timeout_seconds=timeout,
        )
    except IntegrityError as error:
        raise ValueError("This target already has a pending or running job.") from error
    record("JOB_QUEUED", "job", job.pk, project_id=target.project_id, actor=actor)
    return job


@transaction.atomic
def request_cancel(job, actor):
    now = timezone.now()
    if AssessmentJob.objects.filter(pk=job.pk, state=State.PENDING).update(
        state=State.CANCELLED,
        declarations="",
        completed_at=now,
        cancel_requested=True,
    ):
        record("JOB_CANCELLED", "job", job.pk, project_id=job.target.project_id, actor=actor)
    elif AssessmentJob.objects.filter(pk=job.pk, state=State.RUNNING, cancel_requested=False).update(
        cancel_requested=True
    ):
        record("JOB_CANCEL_REQUESTED", "job", job.pk, project_id=job.target.project_id, actor=actor)
    job.refresh_from_db()
    return job


def _allowed(job):
    scope = job.target.project.configuration.allowed_origins
    return (
        job.requested_by is not None
        and job.requested_by.is_active
        and projects_for(job.requested_by, ANALYZE).filter(pk=job.target.project_id).exists()
        and (not scope or job.target.origin in scope)
    )


@transaction.atomic
def _finish(job, state, error="", report=None):
    active = AssessmentJob.objects.filter(pk=job.pk, state=State.RUNNING)
    if not active.update(state=State.RUNNING):
        return
    current = active.select_related("target__project__configuration", "requested_by").get()
    if current.cancel_requested:
        state, error, report = State.CANCELLED, "", None
    if report is not None and not _allowed(current):
        state, error, report = State.FAILED, "SCOPE_OR_ROLE_CHANGED", None
    if report is not None:
        current.scan, _ = store_snapshot(
            current.target, "offline-html", identity(settings.SECRET_KEY, ["job", current.pk]), report
        )
    current.state = state
    current.error_code = error
    current.declarations = ""
    current.completed_at = timezone.now()
    current.save(update_fields=["scan", "state", "error_code", "declarations", "completed_at"])
    record(f"JOB_{state}", "job", job.pk, project_id=job.target.project_id)


def _execute(job, should_stop: Callable[[], bool]):
    payload = json.dumps(
        {"origin": job.target.origin, "declarations": job.declarations, "truncated": job.truncated}
    ).encode()
    deadline = monotonic() + job.timeout_seconds
    with (
        subprocess.Popen(
            [sys.executable, "-m", "webscan.workspace.job_runner"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={
                key: os.environ[key]
                for key in ("PATH", "PYTHONPATH", "SYSTEMROOT", "LANG", "LC_ALL")
                if key in os.environ
            },
        ) as worker,
        ThreadPoolExecutor(max_workers=1) as io,
    ):
        try:
            # Python 3.10 da timeoutdan so‘ng stdin yozuvi davom etmasligi mumkin.
            transfer = io.submit(worker.communicate, input=payload)
            while True:
                if should_stop() or AssessmentJob.objects.filter(pk=job.pk, cancel_requested=True).exists():
                    return State.CANCELLED, "", None
                remaining = deadline - monotonic()
                if remaining <= 0:
                    return State.FAILED, "DEADLINE_EXCEEDED", None
                done, _ = wait([transfer], timeout=min(0.1, remaining))
                if done:
                    output, _ = transfer.result()
                    break
            if worker.returncode or len(output) > 4 * 1024 * 1024:
                return State.FAILED, "WORKER_OUTPUT_ERROR", None
            report = _safe_snapshot(decode_scan_report(output), job.target, "offline-html")
            return State.COMPLETED, "", report
        finally:
            if worker.poll() is None:
                worker.kill()
                worker.wait()


def run_next(should_stop: Callable[[], bool] = lambda: False) -> bool:
    """Claim one job, or return False when the queue is empty."""
    if should_stop():
        return False
    stale_cutoff = timezone.now() - timedelta(seconds=90)
    for stale in (
        AssessmentJob.objects.select_related("target")
        .filter(state=State.RUNNING, started_at__lt=stale_cutoff)
        .order_by("started_at", "pk")[:20]
    ):
        _finish(stale, State.FAILED, "WORKER_LOST")
    job = (
        AssessmentJob.objects.select_related("target__project__configuration")
        .filter(state=State.PENDING)
        .order_by("created_at", "pk")
        .first()
    )
    if job is None or should_stop():
        return False
    with transaction.atomic():
        if not AssessmentJob.objects.filter(pk=job.pk, state=State.PENDING).update(
            state=State.RUNNING, started_at=timezone.now()
        ):
            return True
        record("JOB_RUNNING", "job", job.pk, project_id=job.target.project_id)
    try:
        if should_stop():
            _finish(job, State.CANCELLED)
        elif not _allowed(job):
            _finish(job, State.FAILED, "SCOPE_OR_ROLE_CHANGED")
        else:
            outcome = _execute(job, should_stop)
            final = (State.CANCELLED,) if should_stop() else outcome
            _finish(job, *final)
    except KeyboardInterrupt:
        _finish(job, State.CANCELLED)
        raise
    except (OSError, ValueError):
        _finish(job, State.FAILED, "ASSESSMENT_ERROR")
    return True
