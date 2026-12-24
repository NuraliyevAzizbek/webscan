"""SQLite persistence for an authenticated local assessment workspace."""

from django.conf import settings
from django.db import models


class Project(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    name = models.CharField(max_length=120)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["owner", "name"], name="workspace_unique_project")]


class Membership(models.Model):
    class Role(models.TextChoices):
        ADMIN = "ADMIN", "Administrator"
        ANALYST = "ANALYST", "Security Analyst"
        REVIEWER = "REVIEWER", "Reviewer"
        VIEWER = "VIEWER", "Read-only Viewer"

    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name="memberships")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField(max_length=12, choices=Role.choices)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["project", "user"], name="workspace_unique_membership")
        ]


class AuditEvent(models.Model):
    project = models.ForeignKey(Project, on_delete=models.CASCADE, null=True, related_name="audit_events")
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    action = models.CharField(max_length=32, db_index=True)
    object_type = models.CharField(max_length=16)
    object_id = models.PositiveBigIntegerField(null=True)
    details = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        indexes = [models.Index(fields=["project", "-created_at", "-id"], name="ws_audit_project_order")]


class Configuration(models.Model):
    project = models.OneToOneField(Project, on_delete=models.CASCADE, related_name="configuration")
    allowed_origins = models.JSONField(default=list)
    assessment_profiles = models.JSONField(default=dict)


class Target(models.Model):
    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name="targets")
    label = models.CharField(max_length=120)
    origin = models.CharField(max_length=300)
    identity = models.CharField(max_length=64, editable=False)
    asset_type = models.CharField(
        max_length=12, choices=(("WEB", "Web application"), ("SERVICE", "Service inventory")), default="WEB"
    )
    tags = models.JSONField(default=list)
    owner_label = models.CharField(max_length=100, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["project", "identity"], name="workspace_unique_target")
        ]


class Scan(models.Model):
    target = models.ForeignKey(Target, on_delete=models.CASCADE, related_name="scans")
    source = models.CharField(max_length=24)
    identity = models.CharField(max_length=64, editable=False)
    started_at = models.DateTimeField(null=True)
    ingested_at = models.DateTimeField(auto_now_add=True, db_index=True)
    duration_seconds = models.FloatField(null=True)
    http_status = models.PositiveSmallIntegerField(null=True)

    class Meta:
        indexes = [
            models.Index(fields=["target", "source", "-ingested_at", "-id"], name="ws_scan_recent_source")
        ]
        constraints = [models.UniqueConstraint(fields=["target", "identity"], name="workspace_unique_scan")]


class ScanModule(models.Model):
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="modules")
    key = models.CharField(max_length=24)
    outcome = models.CharField(max_length=20)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["scan", "key"], name="workspace_unique_scan_module")]


class FindingRecord(models.Model):
    class State(models.TextChoices):
        OPEN = "OPEN"
        ACKNOWLEDGED = "ACKNOWLEDGED"
        IN_REVIEW = "IN_REVIEW"
        ACCEPTED_RISK = "ACCEPTED_RISK"
        FALSE_POSITIVE = "FALSE_POSITIVE"
        RESOLVED = "RESOLVED"
        REOPENED = "REOPENED"

    target = models.ForeignKey(Target, on_delete=models.CASCADE, related_name="findings")
    identity = models.CharField(max_length=64, editable=False)
    check_id = models.CharField(max_length=20)
    source = models.CharField(max_length=24)
    module = models.CharField(max_length=24)
    title = models.CharField(max_length=140)
    severity = models.CharField(max_length=10, db_index=True)
    confidence = models.CharField(max_length=8, db_index=True)
    state = models.CharField(max_length=16, choices=State.choices, default=State.OPEN, db_index=True)
    reviewed_at = models.DateTimeField(null=True)
    first_seen = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now=True, db_index=True)
    source_observed_at = models.DateTimeField(null=True)
    assignee = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    remediation_due = models.DateField(null=True, blank=True)
    reviewer_note = models.CharField(max_length=500, blank=True)
    remediation_note = models.CharField(max_length=500, blank=True)
    cvss_vector = models.CharField(max_length=100, blank=True)

    class Meta:
        indexes = [models.Index(fields=["target", "remediation_due", "state"], name="ws_finding_due_state")]
        constraints = [
            models.UniqueConstraint(fields=["target", "identity"], name="workspace_unique_finding")
        ]


class FindingOccurrence(models.Model):
    finding = models.ForeignKey(FindingRecord, on_delete=models.CASCADE, related_name="occurrences")
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="occurrences")
    severity = models.CharField(max_length=10)
    confidence = models.CharField(max_length=8)
    status = models.CharField(max_length=10)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["finding", "scan"], name="workspace_unique_occurrence")
        ]


class Evidence(models.Model):
    occurrence = models.OneToOneField(FindingOccurrence, on_delete=models.CASCADE, related_name="evidence")
    statement = models.CharField(max_length=240)


class ScanError(models.Model):
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="scan_errors")
    ordinal = models.PositiveIntegerField()
    code = models.CharField(max_length=30)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["scan", "ordinal"], name="workspace_unique_scan_error")
        ]


class Report(models.Model):
    scan = models.OneToOneField(Scan, on_delete=models.CASCADE, related_name="report")
    document = models.JSONField()


class AssessmentJob(models.Model):
    class State(models.TextChoices):
        PENDING = "PENDING"
        RUNNING = "RUNNING"
        COMPLETED = "COMPLETED"
        FAILED = "FAILED"
        CANCELLED = "CANCELLED"

    target = models.ForeignKey(Target, on_delete=models.CASCADE, related_name="jobs")
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    state = models.CharField(max_length=12, choices=State.choices, default=State.PENDING, db_index=True)
    declarations = models.TextField(blank=True)
    truncated = models.BooleanField(default=False)
    timeout_seconds = models.PositiveSmallIntegerField(default=5)
    cancel_requested = models.BooleanField(default=False)
    error_code = models.CharField(max_length=30, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True)
    completed_at = models.DateTimeField(null=True)
    scan = models.OneToOneField(Scan, on_delete=models.SET_NULL, null=True)

    class Meta:
        indexes = [
            models.Index(fields=["state", "created_at", "id"], name="ws_job_queue_order"),
            models.Index(fields=["state", "started_at", "id"], name="ws_job_stale_order"),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["target"],
                condition=models.Q(state__in=["PENDING", "RUNNING"]),
                name="workspace_unique_active_job",
            )
        ]


class ReviewNotification(models.Model):
    recipient = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    finding = models.ForeignKey(FindingRecord, on_delete=models.CASCADE)
    event = models.ForeignKey(AuditEvent, on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)
    read_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["recipient", "event"], name="ws_notice_per_event")]
        indexes = [models.Index(fields=["recipient", "read_at", "-id"], name="ws_notice_recipient_read")]
