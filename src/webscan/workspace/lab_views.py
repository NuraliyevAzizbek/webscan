"""Explicit opt-in lab-only live assessment; the offline queue is unchanged."""

from importlib.util import find_spec
from threading import Lock
from time import monotonic

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import DatabaseError
from django.shortcuts import get_object_or_404
from rest_framework import serializers
from rest_framework.decorators import api_view, parser_classes
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.parsers import JSONParser
from rest_framework.response import Response

from webscan.core.lab import LAB_WEB_PORTS, assess_lab, lab_origin
from webscan.integrations.browser_lab import assess_browser_lab
from webscan.reporting.scan_report import OutputFormat, render_report

from .access import ANALYZE, targets_for
from .models import Target
from .privacy import target_identity
from .services import import_snapshot

_enabled = False
_dashboard_port = 8766
_lock = Lock()
_last_finished = 0.0


def configure_lab_service(enabled: bool, dashboard_port: int) -> None:
    """Only the explicit loopback development-server command enables this mode."""
    global _enabled, _dashboard_port, _last_finished
    _enabled = enabled
    _dashboard_port = dashboard_port
    _last_finished = 0.0


def _available(request) -> bool:
    return _enabled and request.META.get("REMOTE_ADDR") in {"127.0.0.1", "::1"}


def _eligible(target: Target) -> bool:
    try:
        origin = lab_origin(target.origin, dashboard_port=_dashboard_port)
    except ValueError:
        return False
    return (
        target.asset_type == "WEB"
        and origin in target.project.configuration.allowed_origins
        and target.identity == target_identity(origin, settings.SECRET_KEY)
    )


class LabInput(serializers.Serializer):
    target = serializers.IntegerField(min_value=1, max_value=10**18 - 1)
    confirm_local_lab = serializers.BooleanField()
    mode = serializers.ChoiceField(choices=("http", "browser"), default="http")

    def validate(self, values):
        if not values["confirm_local_lab"]:
            raise serializers.ValidationError("Confirm that you own the local laboratory.")
        return values


@api_view(["GET", "POST"])
@parser_classes([JSONParser])
def lab_assessment(request):
    global _last_finished
    if request.method == "GET":
        enabled = _available(request)
        return Response(
            {
                "enabled": enabled,
                "browser_installed": enabled and find_spec("playwright") is not None,
                "ports": [port for port in LAB_WEB_PORTS if port != _dashboard_port] if enabled else [],
            }
        )
    if not _available(request):
        raise PermissionDenied("Laboratory assessment is disabled.")
    if (
        not isinstance(request.data, dict)
        or not {"target", "confirm_local_lab"} <= set(request.data)
        or set(request.data) - {"target", "confirm_local_lab", "mode"}
    ):
        raise ValidationError("Provide a target ID, explicit confirmation and optional mode.")
    if type(request.data["target"]) is not int:
        raise ValidationError("Target ID must be an integer.")
    if request.data["confirm_local_lab"] is not True:
        raise ValidationError("Confirm that you own the local laboratory.")
    input_data = LabInput(data=request.data)
    input_data.is_valid(raise_exception=True)

    def authorized_target(actor):
        return get_object_or_404(
            targets_for(Target.objects.select_related("project__configuration"), actor, ANALYZE),
            pk=input_data.validated_data["target"],
        )

    target = authorized_target(request.user)
    if not _eligible(target):
        raise ValidationError("Target must be an explicitly scoped, registered local lab root origin.")
    if not _lock.acquire(blocking=False):
        return Response({"detail": "A laboratory assessment is running."}, status=503)
    try:
        if _last_finished and monotonic() - _last_finished < 2:
            return Response({"detail": "Wait before starting a new laboratory assessment."}, status=503)
        # Recheck after lock acquisition and again before persistence.
        target = authorized_target(request.user)
        if not _eligible(target):
            raise ValidationError("The target is no longer in scope.")
        try:
            report = (
                assess_browser_lab(target.origin)
                if input_data.validated_data["mode"] == "browser"
                else assess_lab(target.origin)
            )
        except ValueError as error:
            raise ValidationError(str(error)) from error
        actor = get_user_model().objects.filter(pk=request.user.pk, is_active=True).first()
        if actor is None:
            raise PermissionDenied("Account is unavailable.")
        target = authorized_target(actor)
        if not _eligible(target):
            raise ValidationError("The target is no longer in scope.")
        data = render_report(report, OutputFormat.JSON)
        assert isinstance(data, str)
        try:
            scan, created = import_snapshot(
                target,
                "webscan",
                data.encode("utf-8"),
                actor=actor,
                require_explicit_scope=True,
                local_lab_mode=input_data.validated_data["mode"],
            )
        except ValueError as error:
            raise ValidationError(
                "Assessment could not be stored. Review the target and report limits."
            ) from error
        return Response(
            {
                "id": scan.pk,
                "created": created,
                "errors": len(report.errors),
                "complete": report.dataset_complete,
            },
            status=201 if created else 200,
        )
    except DatabaseError:
        return Response({"detail": "Workspace database is busy or unavailable."}, status=503)
    finally:
        _last_finished = monotonic()
        _lock.release()
