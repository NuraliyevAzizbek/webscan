"""Project-scoped inventory, assessment queue, membership and audit API."""

import csv
import json

from django.contrib.auth import get_user_model
from django.db import OperationalError, transaction
from django.db.models import Case, Count, IntegerField, Q, Value, When
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.decorators import api_view, parser_classes
from rest_framework.exceptions import ValidationError
from rest_framework.parsers import MultiPartParser
from rest_framework.response import Response

from webscan.core.cvss import score_vector
from webscan.core.models import Confidence, Finding, ScanReport, Severity, Status
from webscan.core.risk import RULES
from webscan.core.standards import ASVS, ASVS_FRONTEND, ASVS_TRANSPORT, RULE_MAPPINGS, coverage_matrix
from webscan.reporting.scan_report import OutputFormat, render_report

from .access import ADMIN, ANALYZE, projects_for, targets_for
from .analytics import observation_trend
from .audit import record
from .declarations import MAX_CAPTURE
from .jobs import enqueue, request_cancel
from .models import (
    AssessmentJob,
    AuditEvent,
    FindingOccurrence,
    FindingRecord,
    Membership,
    Project,
    Report,
    ReviewNotification,
    Scan,
    ScanError,
    ScanModule,
    Target,
)
from .pagination import WorkspacePagination
from .serializers import TargetSerializer
from .views import _id, _scope


def _page(request, query, encode):
    pagination = WorkspacePagination()
    return pagination.get_paginated_response(
        [encode(row) for row in pagination.paginate_queryset(query, request)]
    )


def _member(row):
    return {"id": row.user_id, "username": row.user.username, "role": row.role}


class MembershipInput(serializers.Serializer):
    username = serializers.CharField(max_length=150)
    role = serializers.ChoiceField(choices=Membership.Role.choices)


@api_view(["GET", "POST"])
def members(request, pk):
    editable = request.method == "POST"
    query = Project.objects.filter(owner=request.user) if editable else projects_for(request.user, ADMIN)
    project = get_object_or_404(query, pk=_id(pk))
    if not editable:
        return _page(request, project.memberships.select_related("user").order_by("pk"), _member)
    payload = MembershipInput(data=request.data)
    payload.is_valid(raise_exception=True)
    user = get_object_or_404(
        get_user_model().objects.filter(is_active=True).exclude(pk=project.owner_id),
        username=payload.validated_data["username"],
    )
    role = payload.validated_data["role"]
    with transaction.atomic():
        previous, created = Membership.objects.update_or_create(
            project=project, user=user, defaults={"role": role}
        )
        record(
            "MEMBER_GRANTED" if created else "MEMBER_ROLE_UPDATED",
            "account",
            user.pk,
            project_id=project.pk,
            actor=request.user,
            details={"role": role},
        )
    return Response(_member(previous), status=201 if created else 200)


@api_view(["DELETE"])
def member_remove(request, pk, user_id):
    project = get_object_or_404(Project.objects.filter(owner=request.user), pk=_id(pk))
    with transaction.atomic():
        row = get_object_or_404(project.memberships, user_id=_id(user_id))
        project_targets = Target.objects.filter(project=project)
        FindingRecord.objects.filter(target__in=project_targets, assignee_id=row.user_id).update(
            assignee=None
        )
        record(
            "MEMBER_REVOKED",
            "account",
            row.user_id,
            project_id=project.pk,
            actor=request.user,
            details={"role": row.role},
        )
        row.delete()
    return Response(status=204)


def _audit(row):
    return {
        "id": row.pk,
        "actor": row.actor_id,
        "project": row.project_id,
        "action": row.action,
        "object_type": row.object_type,
        "object_id": row.object_id,
        "created_at": row.created_at,
        "details": row.details,
    }


@api_view(["GET"])
def audit_events(request):
    query = AuditEvent.objects.filter(
        Q(actor=request.user, project__isnull=True)
        | Q(project_id__in=projects_for(request.user, ADMIN).values("pk"))
    ).order_by("-created_at", "-pk")
    if request.query_params.get("project"):
        query = query.filter(project_id=_id(request.query_params["project"]))
    action = request.query_params.get("action", "")
    if action:
        if len(action) > 32:
            raise ValidationError("Invalid action filter.")
        query = query.filter(action=action)
    if request.query_params.get("format") == "csv":
        response = HttpResponse(
            content_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="webscan-audit.csv"',
                "Cache-Control": "no-store",
            },
        )
        keys = tuple(_audit(AuditEvent()))
        writer = csv.writer(response)
        writer.writerow(keys)
        rows = list(query[:1001])
        for row in rows[:1000]:
            writer.writerow(
                [
                    json.dumps(value, sort_keys=True) if isinstance(value, dict) else value
                    for value in _audit(row).values()
                ]
            )
        response["X-WebScan-Truncated"] = "true" if len(rows) > 1000 else "false"
        return response
    return _page(request, query, _audit)


def _job(row):
    return {
        "id": row.pk,
        "project": row.target.project_id,
        "target": row.target_id,
        "module": "html",
        "state": row.state,
        "timeout_seconds": row.timeout_seconds,
        "created_at": row.created_at,
        "started_at": row.started_at,
        "completed_at": row.completed_at,
        "cancel_requested": row.cancel_requested,
        "error_code": row.error_code or None,
        "truncated": row.truncated,
        "scan": row.scan_id,
    }


class JobInput(serializers.Serializer):
    target = serializers.IntegerField(min_value=1, max_value=10**18 - 1)
    module = serializers.ChoiceField(choices=["html"])
    timeout_seconds = serializers.IntegerField(min_value=1, max_value=30, required=False)
    profile = serializers.RegexField(r"^[A-Za-z0-9_-]{1,32}$", required=False)
    file = serializers.FileField()

    def validate(self, data):
        if "profile" in data and "timeout_seconds" in data:
            raise serializers.ValidationError("Choose an assessment profile or an explicit deadline.")
        return data

    def validate_file(self, value):
        if value.size > MAX_CAPTURE:
            raise serializers.ValidationError("HTML capture exceeds 128 KiB.")
        return value


def _job_query(request, roles=None):
    projects = projects_for(request.user) if roles is None else projects_for(request.user, roles)
    return (
        AssessmentJob.objects.filter(target__project_id__in=projects.values("pk"))
        .defer("declarations")
        .select_related("target")
        .order_by("-created_at", "-pk")
    )


@api_view(["GET", "POST"])
@parser_classes([MultiPartParser])
def jobs(request):
    if request.method == "GET":
        return _page(
            request,
            _scope(_job_query(request), request.query_params, "target__project_id", "target_id"),
            _job,
        )
    payload = JobInput(data=request.data)
    payload.is_valid(raise_exception=True)
    values = payload.validated_data
    target = get_object_or_404(
        targets_for(Target.objects.select_related("project__configuration"), request.user, ANALYZE),
        pk=values["target"],
    )
    try:
        job = enqueue(
            target,
            request.user,
            values["file"].read(MAX_CAPTURE + 1),
            values.get("timeout_seconds", 5),
            profile=values.get("profile"),
        )
    except ValueError as error:
        raise ValidationError(str(error)) from error
    except OperationalError:
        return Response({"detail": "Workspace busy. Retry shortly."}, status=503)
    return Response(_job(job), status=202)


@api_view(["GET"])
def job_detail(request, pk):
    return Response(_job(get_object_or_404(_job_query(request), pk=_id(pk))))


@api_view(["POST"])
def job_cancel(request, pk):
    job = get_object_or_404(_job_query(request, ANALYZE), pk=_id(pk))
    try:
        return Response(_job(request_cancel(job, request.user)))
    except OperationalError:
        return Response({"detail": "Workspace busy. Retry shortly."}, status=503)


def asset_inventory(target):
    recent = list(
        Scan.objects.filter(target=target)
        .only("source", "ingested_at", "started_at")
        .order_by("-ingested_at", "-pk")[:10]
    )
    observations = []
    for report in (
        Report.objects.filter(scan__in=recent)
        .select_related("scan")
        .order_by("-scan_id")
        .iterator(chunk_size=1)
    ):
        for item in report.document.get("findings", []):
            statement = item.get("evidence", "")
            if statement.startswith(("Source technology labels: ", "Nmap reported open ")):
                observations.append(
                    {
                        "statement": statement,
                        "scan": report.scan_id,
                        "source": report.scan.source,
                        "verified": False,
                    }
                )
            if len(observations) == 50:
                break
        if len(observations) == 50:
            break
    return {
        **TargetSerializer(target).data,
        "last_assessment": (recent[0].started_at or recent[0].ingested_at) if recent else None,
        "risk": dict(target.findings.values_list("state").annotate(total=Count("pk"))),
        "severity": dict(
            target.findings.exclude(state__in=["RESOLVED", "FALSE_POSITIVE", "ACCEPTED_RISK"])
            .values_list("severity")
            .annotate(total=Count("pk"))
        ),
        "recent_scans": [
            {"id": row.pk, "source": row.source, "ingested_at": row.ingested_at} for row in recent
        ],
        "observations": observations,
        "risk_trend": observation_trend(Scan.objects.filter(target=target), FindingOccurrence.objects.all()),
        "limitations": [
            "Observations from the last 10 stored assessments, capped at 50. Imported evidence is unverified."
        ],
    }


class AssetMetadata(serializers.ModelSerializer):
    tags = serializers.ListField(
        child=serializers.RegexField(r"^[A-Za-z0-9_-]{1,32}$"), max_length=20, required=False
    )

    class Meta:
        model = Target
        fields = ("label", "asset_type", "tags", "owner_label")


@api_view(["GET", "PATCH"])
def asset_detail(request, pk):
    query = (
        targets_for(Target.objects.all(), request.user, ANALYZE)
        if request.method == "PATCH"
        else targets_for(Target.objects.all(), request.user)
    )
    target = get_object_or_404(query, pk=_id(pk))
    if request.method == "PATCH":
        changes = AssetMetadata(target, data=request.data, partial=True)
        changes.is_valid(raise_exception=True)
        if not changes.validated_data or set(request.data) - set(changes.fields):
            raise ValidationError("Supply only editable asset metadata fields.")
        with transaction.atomic():
            query.filter(pk=target.pk).update(**changes.validated_data)
            target.refresh_from_db()
            record(
                "TARGET_UPDATED",
                "target",
                target.pk,
                project_id=target.project_id,
                actor=request.user,
                details={"fields": sorted(changes.validated_data)},
            )
    return Response(asset_inventory(target))


@api_view(["GET"])
def finding_reviews(request, pk):
    projects = projects_for(request.user).values("pk")
    finding = get_object_or_404(
        FindingRecord.objects.filter(target__project_id__in=projects).select_related("target"), pk=_id(pk)
    )
    return _page(
        request,
        AuditEvent.objects.filter(
            project_id=finding.target.project_id,
            object_type="finding",
            object_id=finding.pk,
        ).order_by("-created_at", "-pk"),
        _audit,
    )


@api_view(["GET"])
def standards(request):
    return Response(
        {
            "owasp_top10": "2025",
            "asvs": "5.0.0",
            "asvs_reference": ASVS,
            "asvs_sections": [ASVS_FRONTEND, ASVS_TRANSPORT],
            "coverage": coverage_matrix(),
            "rules": RULE_MAPPINGS,
            "limitations": ["Rule relationships only. Compliance and unmapped categories were not tested."],
        }
    )


@api_view(["GET"])
def portfolio_report(request, kind, pk):
    if kind == "projects":
        project = get_object_or_404(projects_for(request.user), pk=_id(pk))
        target_query = Target.objects.filter(project=project)
        title = f"Project {project.pk}: {project.name}"
    elif kind == "assets":
        asset = get_object_or_404(targets_for(Target.objects.all(), request.user), pk=_id(pk))
        target_query = Target.objects.filter(pk=asset.pk)
        title = asset.origin
    else:
        raise ValidationError("Choose projects or assets.")
    profile = request.query_params.get("profile", "executive")
    if profile not in {"executive", "technical", "remediation", "lifecycle", "standards", "risk-trend"}:
        raise ValidationError("Unknown portfolio report profile.")
    output_name = request.query_params.get("format", "json")
    if output_name not in {"json", "html", "pdf", "csv"}:
        raise ValidationError("Choose json, html, pdf or csv.")
    findings = FindingRecord.objects.filter(target__in=target_query)
    scans = Scan.objects.filter(target__in=target_query)
    active = findings.exclude(state__in=["RESOLVED", "FALSE_POSITIVE", "ACCEPTED_RISK"])
    errors = dict(ScanError.objects.filter(scan__in=scans).values_list("code").annotate(total=Count("pk")))
    count_by_module = {}
    for row in ScanModule.objects.filter(scan__in=scans).values("key", "outcome").annotate(total=Count("pk")):
        count_by_module.setdefault(row["key"], {})[row["outcome"]] = row["total"]
    portfolio = {
        "profile": profile,
        "scan_errors": errors,
        "module_outcomes": count_by_module,
        "assets": target_query.count(),
        "assessments": scans.count(),
        "open_concerns": active.count(),
        "lifecycle": dict(findings.values_list("state").annotate(total=Count("pk"))),
        "open_severity": dict(active.values_list("severity").annotate(total=Count("pk"))),
    }
    if profile in {"risk-trend", "executive"}:
        portfolio["risk_trend"] = observation_trend(scans, FindingOccurrence.objects.all())
    if profile == "remediation":
        portfolio["overdue"] = active.filter(remediation_due__lt=timezone.localdate()).count()
        portfolio["scheduled"] = active.filter(remediation_due__gte=timezone.localdate()).count()
    if kind == "assets":
        inventory = asset_inventory(asset)
        portfolio["asset"] = {
            key: value
            for key, value in inventory.items()
            if key in ("id", "asset_type", "tags", "owner_label", "observations")
        }
    if profile == "standards":
        portfolio["owasp_2025_coverage"] = coverage_matrix()
        portfolio["asvs_version"] = "5.0.0"
        portfolio["mapped_finding_counts"] = dict(
            findings.filter(check_id__in=RULE_MAPPINGS).values_list("check_id").annotate(total=Count("pk"))
        )
    selected = active if profile == "remediation" else findings
    rows = []
    if profile in {"technical", "remediation", "lifecycle"}:
        priority = Case(
            *(When(severity=level.value, then=Value(rank)) for rank, level in enumerate(Severity)),
            default=Value(0),
            output_field=IntegerField(),
        )
        rows = list(selected.select_related("target").order_by(priority.desc(), "-last_seen", "pk")[:201])
    limitations = [
        "Stored workspace data only. Unchecked controls and modules require independent assessment.",
        "Imported observations were not independently verified. Source severity and manual CVSS are separate.",
    ]
    if len(rows) > 200:
        limitations.append("Detailed rows are capped at 200. Portfolio totals include all matching findings.")
    entries = []
    for row in rows[:200]:
        _, _, recommendation, refs = RULES.get(row.check_id, ("", "", "Review the source report.", ()))
        score = score_vector(row.cvss_vector)[1] if row.cvss_vector else "NOT SCORED"
        entries.append(
            Finding(
                module=row.module,
                target=row.target.origin,
                check_id=row.check_id,
                title=row.title,
                severity=Severity(row.severity),
                confidence=Confidence(row.confidence),
                status=Status.WARNING
                if row.state not in {"RESOLVED", "FALSE_POSITIVE", "ACCEPTED_RISK"}
                else Status.OBSERVED,
                description=(
                    f"State {row.state}. Source {row.source}. Manual CVSS {score}. "
                    f"Remediation due {row.remediation_due or 'Unscheduled'}."
                ),
                recommendation=recommendation,
                evidence="Derived from the normalized workspace finding.",
                reference=" ".join(refs),
            )
        )
    report = ScanReport(
        target=title,
        final_url=None,
        http_status=None,
        started_at=timezone.now().isoformat(),
        duration_seconds=None,
        modules=[],
        findings=entries,
        errors=[f"{code}: {count}" for code, count in sorted(errors.items())],
        limitations=limitations,
        dataset_complete=False,
        source="workspace-portfolio",
    )
    try:
        rendered = render_report(report, OutputFormat(output_name), portfolio=portfolio)
    except ValueError as error:
        raise ValidationError(str(error)) from error
    mime = {"json": "application/json", "html": "text/html", "pdf": "application/pdf", "csv": "text/csv"}
    return HttpResponse(
        rendered,
        content_type=mime[output_name],
        headers={
            "Content-Disposition": f'attachment; filename="webscan-{kind}-{pk}-{profile}.{output_name}"',
            "Cache-Control": "no-store",
        },
    )


def _notification_query(request):
    projects = projects_for(request.user).values("pk")
    return ReviewNotification.objects.filter(recipient=request.user, finding__target__project_id__in=projects)


def _notification(row):
    return {
        "id": row.pk,
        "finding": row.finding_id,
        "project": row.finding.target.project_id,
        "action": row.event.action,
        "details": row.event.details,
        "created_at": row.created_at,
        "read_at": row.read_at,
    }


@api_view(["GET"])
def notifications(request):
    query = _notification_query(request)
    unread = query.filter(read_at__isnull=True)
    selected = unread if request.query_params.get("unread") == "true" else query
    response = _page(
        request, selected.select_related("finding__target", "event").order_by("-pk"), _notification
    )
    response.data["unread"] = unread.count()
    return response


@api_view(["POST"])
def notification_read(request, pk):
    query = _notification_query(request)
    row = get_object_or_404(query.select_related("finding__target", "event"), pk=_id(pk))
    query.filter(pk=row.pk, read_at__isnull=True).update(read_at=timezone.now())
    row.refresh_from_db(fields=["read_at"])
    return Response(_notification(row))


@api_view(["GET"])
def retention_plan(request, pk):
    from .retention import preview

    project = get_object_or_404(Project.objects.filter(owner=request.user), pk=_id(pk))
    days = _id(request.query_params.get("days", "90"))
    try:
        return Response(preview(project.pk, days))
    except ValueError as error:
        raise ValidationError({"days": str(error)}) from error
