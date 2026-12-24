"""Owner-scoped REST endpoints for report review and local persistence."""

from collections import Counter
from dataclasses import asdict
from datetime import timedelta
from pathlib import Path

from django.contrib.auth.decorators import login_required
from django.db import OperationalError, transaction
from django.db.models import Case, Count, F, IntegerField, Q, Value, When
from django.http import FileResponse, HttpResponse, HttpResponseNotFound
from django.shortcuts import get_object_or_404, render
from django.utils import timezone
from rest_framework import generics, permissions, status
from rest_framework.decorators import api_view, parser_classes, permission_classes
from rest_framework.exceptions import ValidationError
from rest_framework.parsers import MultiPartParser
from rest_framework.response import Response

from webscan.core.models import Confidence, Severity
from webscan.reporting.history import compare_reports
from webscan.reporting.scan_report import OutputFormat, parse_scan_report, render_report
from webscan.reporting.sources import REPORT_LOADERS

from .access import ADMIN, ANALYZE, CLOSED_STATES, READ, REVIEW, projects_for, targets_for
from .analytics import observation_trend
from .audit import record
from .models import AssessmentJob, FindingOccurrence, FindingRecord, ReviewNotification, Scan, Target
from .serializers import (
    FindingSerializer,
    OccurrenceSerializer,
    ProjectSerializer,
    ScanSerializer,
    TargetSerializer,
)
from .services import MAX_IMPORT, import_snapshot


@login_required
def dashboard(request):
    response = render(request, "workspace.html")
    response["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    response["Cache-Control"] = "no-store"
    return response


def asset(request, name):
    media = {"workspace.css": "text/css", "workspace.js": "application/javascript"}
    if name not in media:
        return HttpResponseNotFound()
    return FileResponse(
        (Path(__file__).parent / "assets" / name).open("rb"),
        content_type=media[name],
    )


def _id(value):
    text = str(value)
    if not text.isascii() or not text.isdecimal() or len(text) > 18 or int(text) < 1:
        raise ValidationError("Expected a positive identifier.")
    return int(text)


def _scope(query, params, project_field, target_field):
    if params.get("project"):
        query = query.filter(**{project_field: _id(params["project"])})
    if params.get("target"):
        query = query.filter(**{target_field: _id(params["target"])})
    return query


def _scans(user):
    return Scan.objects.filter(target__project_id__in=projects_for(user).values("pk"))


def _findings(user):
    return FindingRecord.objects.filter(target__project_id__in=projects_for(user).values("pk"))


class ProjectList(generics.ListCreateAPIView):
    serializer_class = ProjectSerializer

    def get_queryset(self):
        return projects_for(self.request.user).select_related("configuration").order_by("name", "id")

    @transaction.atomic
    def perform_create(self, serializer):
        project = serializer.save(owner=self.request.user)
        record("PROJECT_CREATED", "project", project.pk, actor=self.request.user, project_id=project.pk)


class ProjectDetail(generics.RetrieveUpdateAPIView):
    serializer_class = ProjectSerializer

    def get_queryset(self):
        roles = READ if self.request.method in permissions.SAFE_METHODS else ADMIN
        return projects_for(self.request.user, roles).select_related("configuration")

    @transaction.atomic
    def perform_update(self, serializer):
        project = serializer.save()
        if "allowed_origins" in serializer.validated_data:
            record("SCOPE_UPDATED", "project", project.pk, actor=self.request.user, project_id=project.pk)
        if "assessment_profiles" in serializer.validated_data:
            record(
                "ASSESSMENT_PROFILES_UPDATED",
                "project",
                project.pk,
                actor=self.request.user,
                project_id=project.pk,
            )
        if "name" in serializer.validated_data:
            record("PROJECT_UPDATED", "project", project.pk, actor=self.request.user, project_id=project.pk)


class TargetList(generics.ListCreateAPIView):
    serializer_class = TargetSerializer

    def get_queryset(self):
        result = targets_for(Target.objects.all(), self.request.user)
        if self.request.query_params.get("project"):
            result = result.filter(project_id=_id(self.request.query_params["project"]))
        return result.order_by("label", "id")

    @transaction.atomic
    def perform_create(self, serializer):
        target = serializer.save()
        record("TARGET_CREATED", "target", target.pk, actor=self.request.user, project_id=target.project_id)


class ScanList(generics.ListAPIView):
    serializer_class = ScanSerializer

    def get_queryset(self):
        return (
            _scope(_scans(self.request.user), self.request.query_params, "target__project_id", "target_id")
            .select_related("target")
            .prefetch_related("modules")
            .annotate(error_count=Count("scan_errors"))
            .order_by("-ingested_at", "-id")
        )


class FindingList(generics.ListAPIView):
    serializer_class = FindingSerializer

    def get_queryset(self):
        params = self.request.query_params
        result = _scope(
            _findings(self.request.user), params, "target__project_id", "target_id"
        ).select_related("target")
        for key, choices in (
            ("severity", {value.value for value in Severity}),
            ("confidence", {value.value for value in Confidence}),
            ("state", set(FindingRecord.State.values)),
        ):
            if params.get(key):
                value = params[key].upper()
                if value not in choices:
                    raise ValidationError({key: "Invalid filter value."})
                result = result.filter(**{key: value})
        if params.get("module"):
            result = result.filter(module=params["module"][:24])
        if params.get("q"):
            search = params["q"][:120]
            result = result.filter(
                Q(title__icontains=search)
                | Q(check_id__icontains=search)
                | Q(target__origin__icontains=search)
            )
        if params.get("assignee"):
            assignee = params["assignee"]
            result = result.filter(assignee_id=self.request.user.pk if assignee == "me" else _id(assignee))
        if params.get("remediation"):
            today = timezone.localdate()
            filters = {
                "overdue": Q(remediation_due__lt=today) & ~Q(state__in=CLOSED_STATES),
                "scheduled": Q(remediation_due__gte=today) & ~Q(state__in=CLOSED_STATES),
                "unscheduled": Q(remediation_due__isnull=True) & ~Q(state__in=CLOSED_STATES),
            }
            if params["remediation"] not in filters:
                raise ValidationError({"remediation": "Choose overdue, scheduled or unscheduled."})
            result = result.filter(filters[params["remediation"]])
        if params.get("sort") == "due":
            return result.order_by(F("remediation_due").asc(nulls_last=True), "-last_seen", "-id")
        if params.get("sort") == "severity":
            rank = Case(
                *[When(severity=item.value, then=Value(index)) for index, item in enumerate(Severity)],
                default=Value(0),
                output_field=IntegerField(),
            )
            return result.annotate(severity_rank=rank).order_by("-severity_rank", "-last_seen", "-id")
        return result.order_by("-last_seen", "-id")


class FindingDetail(generics.RetrieveUpdateAPIView):
    serializer_class = FindingSerializer
    http_method_names = ["get", "patch", "head", "options"]

    def get_queryset(self):
        roles = READ if self.request.method in permissions.SAFE_METHODS else REVIEW
        return FindingRecord.objects.filter(
            target__project_id__in=projects_for(self.request.user, roles).values("pk")
        ).select_related("target")

    def update(self, request, *args, **kwargs):
        try:
            with transaction.atomic():
                self.get_queryset().filter(pk=_id(kwargs["pk"])).update(state=F("state"))
                return super().update(request, *args, **kwargs)
        except OperationalError:
            return Response({"detail": "Workspace busy. Retry shortly."}, status=503)

    def perform_update(self, serializer):
        before = serializer.instance.state
        prior_score = serializer.instance.cvss_vector
        previous_due = serializer.instance.remediation_due
        previous_assignee = serializer.instance.assignee_id
        timestamp = (
            {"reviewed_at": timezone.now()}
            if serializer.validated_data.get("state", before) != before
            else {}
        )
        finding = serializer.save(**timestamp)
        details = {"before": before, "after": finding.state}
        if prior_score != finding.cvss_vector:
            from webscan.core.cvss import score_vector

            details["score_before"] = score_vector(prior_score)[1] if prior_score else None
            details["score_after"] = score_vector(finding.cvss_vector)[1] if finding.cvss_vector else None
        if finding.remediation_due != previous_due:
            details["due_before"] = previous_due.isoformat() if previous_due else None
            details["due_after"] = finding.remediation_due.isoformat() if finding.remediation_due else None
        if previous_assignee != finding.assignee_id:
            details.update(assignee_before=previous_assignee, assignee_after=finding.assignee_id)
        event = record(
            "FINDING_REVIEWED",
            "finding",
            finding.pk,
            actor=self.request.user,
            project_id=finding.target.project_id,
            details=details,
        )
        recipients = set()
        if previous_assignee != finding.assignee_id:
            recipients.add(finding.assignee_id)
        if previous_due != finding.remediation_due or before != finding.state:
            recipients.update((finding.assignee_id, finding.target.project.owner_id))
        recipients.difference_update((None, self.request.user.pk))
        ReviewNotification.objects.bulk_create(
            [ReviewNotification(recipient_id=user_id, finding=finding, event=event) for user_id in recipients]
        )


class FindingHistory(generics.ListAPIView):
    serializer_class = OccurrenceSerializer

    def get_queryset(self):
        finding = get_object_or_404(_findings(self.request.user), pk=_id(self.kwargs["pk"]))
        return (
            FindingOccurrence.objects.filter(finding=finding)
            .select_related("scan", "evidence")
            .order_by("-scan__ingested_at", "-id")
        )


@api_view(["POST"])
@parser_classes([MultiPartParser])
def report_import(request):
    size = request.META.get("CONTENT_LENGTH", "")
    if (
        not str(size).isascii()
        or not str(size).isdecimal()
        or len(str(size)) > 8
        or int(size) > MAX_IMPORT + 16384
    ):
        return Response({"detail": "A bounded multipart request is required."}, status=413)
    target_id = request.data.get("target")
    source = request.data.get("source", "webscan")
    upload = request.FILES.get("file")
    if (
        not isinstance(source, str)
        or source not in REPORT_LOADERS
        or upload is None
        or len(request.FILES) != 1
        or len(request.FILES.getlist("file")) != 1
        or upload.size > MAX_IMPORT
    ):
        raise ValidationError("Select a supported source and a report file of at most 2 MiB.")
    target = get_object_or_404(
        targets_for(Target.objects.select_related("project__configuration"), request.user, ANALYZE),
        pk=_id(target_id),
    )
    try:
        scan, created = import_snapshot(target, source, upload.read(MAX_IMPORT + 1), actor=request.user)
    except ValueError as error:
        raise ValidationError(str(error)) from error
    except OperationalError:
        return Response({"detail": "The workspace is busy. Retry the import."}, status=503)
    return Response(
        {"id": scan.pk, "created": created, "source": scan.source},
        status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
    )


@api_view(["POST"])
@parser_classes([MultiPartParser])
def report_import_batch(request):
    """Bounded, per-file atomic imports with explicit partial results."""
    source = request.data.get("source", "webscan")
    uploads = request.FILES.getlist("files")
    if (
        not isinstance(source, str)
        or source not in REPORT_LOADERS
        or (len(request.FILES) != 1 or not 1 <= len(uploads) <= 10)
    ):
        raise ValidationError("Choose a supported source and between 1 and 10 report files.")
    target = get_object_or_404(
        targets_for(Target.objects.select_related("project__configuration"), request.user, ANALYZE),
        pk=_id(request.data.get("target")),
    )
    results = []
    for index, upload in enumerate(uploads, 1):
        if upload.size > MAX_IMPORT:
            results.append({"index": index, "status": "FAILED"})
            continue
        try:
            from .commands import import_local_snapshot

            scan, created = import_local_snapshot(target, request.user, source, upload.read(MAX_IMPORT + 1))
            results.append({"index": index, "id": scan.pk, "status": "IMPORTED" if created else "EXISTING"})
        except (ValueError, OSError, OperationalError):
            results.append({"index": index, "status": "FAILED"})
    return Response({"results": results, "failed": sum(row["status"] == "FAILED" for row in results)})


@api_view(["GET"])
def scan_report(request, pk):
    scan = get_object_or_404(_scans(request.user).select_related("report"), pk=_id(pk))
    try:
        output = OutputFormat(request.query_params.get("format", "json"))
        if output is OutputFormat.TERMINAL:
            raise ValueError("Select JSON, CSV, HTML or PDF.")
        report = parse_scan_report(scan.report.document)
        changes = None
        if request.query_params.get("before"):
            baseline = get_object_or_404(
                _scans(request.user).select_related("report"),
                pk=_id(request.query_params["before"]),
                target_id=scan.target_id,
                source=scan.source,
            )
            changes = [
                asdict(item) for item in compare_reports(parse_scan_report(baseline.report.document), report)
            ]
        rendered = render_report(report, output, comparison=changes)
    except ValueError as error:
        raise ValidationError(str(error)) from error
    media = {"json": "application/json", "csv": "text/csv", "html": "text/html", "pdf": "application/pdf"}
    response = HttpResponse(rendered, content_type=media[output.value])
    response["Content-Disposition"] = f'attachment; filename="webscan-{scan.pk}.{output.value}"'
    response["Cache-Control"] = "no-store"
    return response


@api_view(["GET"])
def compare(request):
    scans = _scans(request.user).select_related("report")
    before = get_object_or_404(scans, pk=_id(request.query_params.get("before")))
    after = get_object_or_404(scans, pk=_id(request.query_params.get("after")))
    if before.target_id != after.target_id or before.source != after.source:
        raise ValidationError("Choose reports for the same saved target and source.")
    try:
        changes = compare_reports(
            parse_scan_report(before.report.document), parse_scan_report(after.report.document)
        )
    except ValueError as error:
        raise ValidationError(str(error)) from error
    change_type = request.query_params.get("status")
    valid = {"ADDED", "CHANGED", "NO_LONGER_OBSERVED", "UNVERIFIED_BASELINE", "UNVERIFIED_CURRENT"}
    if change_type and change_type not in valid:
        raise ValidationError({"status": "Invalid comparison status."})
    module = request.query_params.get("module")
    counts = dict(Counter(item.status for item in changes))
    return Response(
        {
            "changes": [
                asdict(item)
                for item in changes
                if (not change_type or change_type == item.status) and (not module or module == item.module)
            ],
            "counts": counts,
        }
    )


@api_view(["GET"])
def overview(request):
    findings = _findings(request.user).exclude(
        state__in=[
            FindingRecord.State.RESOLVED,
            FindingRecord.State.FALSE_POSITIVE,
            FindingRecord.State.ACCEPTED_RISK,
        ]
    )
    scans = _scans(request.user)
    day = timezone.now() - timedelta(days=14)
    trend = (
        scans.filter(ingested_at__gte=day)
        .values("ingested_at__date")
        .annotate(total=Count("id"))
        .order_by("ingested_at__date")
    )
    return Response(
        {
            "projects": projects_for(request.user).count(),
            "targets": targets_for(Target.objects.all(), request.user).count(),
            "scans": scans.count(),
            "open_findings": findings.count(),
            "risk_trend": observation_trend(scans, FindingOccurrence.objects.all()),
            "overdue_findings": findings.filter(remediation_due__lt=timezone.localdate()).count(),
            "severity": dict(findings.values_list("severity").annotate(total=Count("id"))),
            "confidence": dict(findings.values_list("confidence").annotate(total=Count("id"))),
            "lifecycle": dict(_findings(request.user).values_list("state").annotate(total=Count("id"))),
            "trend": [{"date": row["ingested_at__date"], "total": row["total"]} for row in trend],
        }
    )


@api_view(["GET"])
def modules(request):
    from webscan.cli import MODULES

    return Response(
        {
            "modules": [
                {"name": name, "description": description, "execution": "CLI"}
                for name, (description, _) in MODULES.items()
            ],
            "imports": [source.value for source in REPORT_LOADERS],
        }
    )


@api_view(["GET"])
@permission_classes([permissions.AllowAny])
def health(request):
    try:
        AssessmentJob.objects.exists()
    except OperationalError:
        return Response({"status": "unavailable"}, status=503)
    return Response({"status": "ready"})
