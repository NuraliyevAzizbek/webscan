"""Project membership policy shared by workspace endpoints."""

from django.db.models import Q

from .models import FindingRecord, Membership, Project

Role = Membership.Role
ADMIN = {Role.ADMIN}
ANALYZE = {Role.ADMIN, Role.ANALYST}
REVIEW = {Role.ADMIN, Role.REVIEWER}
READ = set(Role.values)


def projects_for(user, roles=READ):
    memberships = Membership.objects.filter(user=user, role__in=roles).values("project_id")
    return Project.objects.filter(Q(owner=user) | Q(pk__in=memberships))


def targets_for(query, user, roles=READ):
    return query.filter(project_id__in=projects_for(user, roles).values("pk"))


CLOSED_STATES = {
    FindingRecord.State.RESOLVED,
    FindingRecord.State.FALSE_POSITIVE,
    FindingRecord.State.ACCEPTED_RISK,
}
