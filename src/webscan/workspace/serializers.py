"""Validated inputs and privacy-preserving API output."""

import re
from urllib.parse import urlsplit

from django.conf import settings
from django.db import IntegrityError, transaction
from rest_framework import serializers

from webscan.core.cvss import score_vector
from webscan.core.risk import RULES
from webscan.core.standards import ASVS, RULE_MAPPINGS, TOP10
from webscan.utils.url_validator import normalize_url

from .access import ANALYZE, projects_for
from .models import Configuration, FindingOccurrence, FindingRecord, Project, Scan, Target
from .privacy import safe_origin, target_identity


class ProjectSerializer(serializers.ModelSerializer):
    allowed_origins = serializers.ListField(
        child=serializers.CharField(max_length=320),
        max_length=50,
        required=False,
        write_only=True,
    )
    assessment_profiles = serializers.DictField(
        child=serializers.IntegerField(min_value=1, max_value=30),
        required=False,
        write_only=True,
    )
    profiles = serializers.DictField(source="configuration.assessment_profiles", read_only=True)
    scope = serializers.ListField(source="configuration.allowed_origins", read_only=True)

    class Meta:
        model = Project
        fields = ["id", "name", "created_at", "scope", "allowed_origins", "profiles", "assessment_profiles"]

    def validate_allowed_origins(self, values):
        origins = []
        for value in values:
            try:
                parsed = urlsplit(normalize_url(value))
                if "://" not in value or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
                    raise ValueError
                origins.append(safe_origin(value))
            except ValueError as error:
                raise serializers.ValidationError(
                    "Enter absolute HTTP(S) origins without paths or queries."
                ) from error
        return list(dict.fromkeys(origins))

    def validate_assessment_profiles(self, values):
        if len(values) > 20 or any(not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name) for name in values):
            raise serializers.ValidationError(
                "Use up to 20 named profiles with letters, digits, hyphen or underscore."
            )
        return values

    @transaction.atomic
    def create(self, data):
        profiles = data.pop("assessment_profiles", {})
        origins = data.pop("allowed_origins", [])
        try:
            project = Project.objects.create(**data)
        except IntegrityError as error:
            raise serializers.ValidationError({"name": "Project name already exists."}) from error
        Configuration.objects.create(project=project, allowed_origins=origins, assessment_profiles=profiles)
        return project

    @transaction.atomic
    def update(self, project, data):
        profiles = data.pop("assessment_profiles", None)
        origins = data.pop("allowed_origins", None)
        try:
            project = super().update(project, data)
        except IntegrityError as error:
            raise serializers.ValidationError({"name": "Project name already exists."}) from error
        updates = {}
        if origins is not None:
            updates["allowed_origins"] = origins
        if profiles is not None:
            updates["assessment_profiles"] = profiles
        if updates:
            Configuration.objects.filter(project=project).update(**updates)
            project.configuration.refresh_from_db()
        return project


class TargetSerializer(serializers.ModelSerializer):
    project = serializers.PrimaryKeyRelatedField(queryset=Project.objects.none())
    url = serializers.CharField(write_only=True, max_length=4096)
    tags = serializers.ListField(
        child=serializers.RegexField(r"^[A-Za-z0-9_-]{1,32}$"), max_length=20, required=False
    )

    class Meta:
        model = Target
        fields = ["id", "label", "project", "origin", "url", "asset_type", "tags", "owner_label"]
        read_only_fields = ["origin"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        request = self.context.get("request")
        if request and request.user and request.user.is_authenticated:
            self.fields["project"].queryset = projects_for(request.user, ANALYZE)

    def validate(self, data):
        try:
            origin = safe_origin(data["url"])
            mark = target_identity(data["url"], settings.SECRET_KEY)
        except ValueError as error:
            raise serializers.ValidationError(
                {"url": "Enter a valid HTTP(S) target without credentials."}
            ) from error
        project = data["project"]
        if project.configuration.allowed_origins and origin not in project.configuration.allowed_origins:
            raise serializers.ValidationError({"url": "Target is outside the project scope."})
        data.update(origin=origin, identity=mark)
        if "tags" in data:
            data["tags"] = list(dict.fromkeys(data["tags"]))
        return data

    def create(self, data):
        data.pop("url")
        try:
            with transaction.atomic():
                return Target.objects.create(**data)
        except IntegrityError as error:
            raise serializers.ValidationError({"url": "Target already exists in this project."}) from error


class ScanSerializer(serializers.ModelSerializer):
    origin = serializers.CharField(source="target.origin", read_only=True)
    modules = serializers.SerializerMethodField()
    errors = serializers.IntegerField(source="error_count", read_only=True)

    class Meta:
        model = Scan
        fields = [
            "id",
            "target",
            "origin",
            "source",
            "started_at",
            "ingested_at",
            "duration_seconds",
            "http_status",
            "modules",
            "errors",
        ]

    def get_modules(self, obj):
        return {module.key: module.outcome for module in obj.modules.all()}


class FindingSerializer(serializers.ModelSerializer):
    origin = serializers.CharField(source="target.origin", read_only=True)
    recommendation = serializers.SerializerMethodField()
    references = serializers.SerializerMethodField()
    cvss = serializers.SerializerMethodField()
    assignee = serializers.IntegerField(
        min_value=1, max_value=10**18 - 1, required=False, allow_null=True, source="assignee_id"
    )

    class Meta:
        model = FindingRecord
        fields = [
            "id",
            "target",
            "origin",
            "check_id",
            "source",
            "module",
            "title",
            "severity",
            "confidence",
            "state",
            "first_seen",
            "last_seen",
            "reviewed_at",
            "recommendation",
            "references",
            "cvss",
            "cvss_vector",
            "reviewer_note",
            "remediation_note",
            "remediation_due",
            "assignee",
        ]
        read_only_fields = [
            field
            for field in fields
            if field
            not in {
                "state",
                "cvss_vector",
                "reviewer_note",
                "remediation_note",
                "remediation_due",
                "assignee",
            }
        ]

    def validate(self, data):
        finding = self.instance
        for key in ("reviewer_note", "remediation_note"):
            note = data.get(key, "")
            if re.search(
                r"[\r\n]|https?://|\b(?:bearer|authorization|password|cookie|token|secret|api.key)\b\s*[:= ]",
                note,
                re.IGNORECASE,
            ):
                raise serializers.ValidationError(
                    {key: "Use a short review note without credentials, URLs or raw evidence."}
                )
        if "cvss_vector" in data and data["cvss_vector"]:
            try:
                data["cvss_vector"] = score_vector(data["cvss_vector"])[0]
            except ValueError as error:
                raise serializers.ValidationError({"cvss_vector": str(error)}) from error
        if (
            data.get("cvss_vector", finding.cvss_vector)
            and not data.get("reviewer_note", finding.reviewer_note).strip()
        ):
            raise serializers.ValidationError(
                {"reviewer_note": "Document the evidence for a manual CVSS score."}
            )
        if (
            data.get("state") == FindingRecord.State.ACCEPTED_RISK
            and not data.get("reviewer_note", finding.reviewer_note).strip()
        ):
            raise serializers.ValidationError(
                {"reviewer_note": "Document the reason for accepting this risk."}
            )
        assignee = data.get("assignee_id")
        if assignee is not None:
            project = finding.target.project
            if (
                assignee != project.owner_id
                and not project.memberships.filter(user_id=assignee, user__is_active=True)
                .exclude(role="VIEWER")
                .exists()
            ):
                raise serializers.ValidationError(
                    {"assignee": "Assignee must be an eligible member of this project."}
                )
        return data

    def get_cvss(self, obj):
        if not obj.cvss_vector:
            return {"status": "NOT_SCORED"}
        vector, score, severity = score_vector(obj.cvss_vector)
        return {
            "status": "REVIEWER_SCORED",
            "version": "3.1",
            "vector": vector,
            "score": score,
            "severity": severity,
        }

    def get_recommendation(self, obj):
        if obj.check_id in RULES:
            return RULES[obj.check_id][2]
        return "Review the original report in an appropriate access-controlled location."

    def get_references(self, obj):
        references = list(RULES[obj.check_id][3]) if obj.check_id in RULES else []
        mapping = RULE_MAPPINGS.get(obj.check_id)
        if mapping:
            references.append(TOP10)
            if mapping["asvs"]:
                references.append(ASVS)
        return references


class OccurrenceSerializer(serializers.ModelSerializer):
    evidence = serializers.CharField(source="evidence.statement", read_only=True)
    observed_at = serializers.DateTimeField(source="scan.started_at", read_only=True)

    class Meta:
        model = FindingOccurrence
        fields = ["scan", "observed_at", "severity", "confidence", "status", "evidence"]
