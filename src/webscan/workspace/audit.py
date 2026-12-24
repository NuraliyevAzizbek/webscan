"""Write structured audit events without request bodies or free-text fields."""

from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.dispatch import receiver

from .models import AuditEvent


def record(action, object_type, object_id=None, *, actor=None, project_id=None, details=None):
    return AuditEvent.objects.create(
        actor=actor,
        project_id=project_id,
        action=action,
        object_type=object_type,
        object_id=object_id,
        details=details or {},
    )


@receiver(user_logged_in, dispatch_uid="webscan-audit-login")
def audit_login(sender, user, **kwargs):
    record("LOGIN", "account", user.pk, actor=user)


@receiver(user_logged_out, dispatch_uid="webscan-audit-logout")
def audit_logout(sender, user, **kwargs):
    if user and user.is_authenticated:
        record("LOGOUT", "account", user.pk, actor=user)
