from django.contrib.auth import views as auth_views
from django.urls import include, path

from . import advanced_views, lab_views, schema, views

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("assets/<str:name>", views.asset, name="workspace-asset"),
    path("login/", auth_views.LoginView.as_view(template_name="login.html"), name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
]

api_patterns = [
    path("health/", views.health),
    path("lab-assessment/", lab_views.lab_assessment),
    path("overview/", views.overview),
    path("modules/", views.modules),
    path("projects/", views.ProjectList.as_view()),
    path("projects/<int:pk>/", views.ProjectDetail.as_view()),
    path("targets/", views.TargetList.as_view()),
    path("scans/", views.ScanList.as_view()),
    path("scans/<int:pk>/report/", views.scan_report),
    path("findings/", views.FindingList.as_view()),
    path("findings/<int:pk>/", views.FindingDetail.as_view()),
    path("findings/<int:pk>/history/", views.FindingHistory.as_view()),
    path("findings/<int:pk>/reviews/", advanced_views.finding_reviews),
    path("reports/import/", views.report_import),
    path("reports/import-batch/", views.report_import_batch),
    path("compare/", views.compare),
    path("projects/<int:pk>/retention-plan/", advanced_views.retention_plan),
    path("projects/<int:pk>/members/", advanced_views.members),
    path("projects/<int:pk>/members/<int:user_id>/", advanced_views.member_remove),
    path("assets/<int:pk>/", advanced_views.asset_detail),
    path("audit/", advanced_views.audit_events),
    path("jobs/", advanced_views.jobs),
    path("jobs/<int:pk>/", advanced_views.job_detail),
    path("jobs/<int:pk>/cancel/", advanced_views.job_cancel),
    path("standards/", advanced_views.standards),
    path("portfolio/<str:kind>/<int:pk>/", advanced_views.portfolio_report),
    path("notifications/", advanced_views.notifications),
    path("notifications/<int:pk>/read/", advanced_views.notification_read),
]

urlpatterns += [
    path("api/v1/openapi.json", schema.openapi),
    path("api/v1/", include((api_patterns, "workspace-v1"))),
    path("api/", include((api_patterns, "workspace-legacy"))),
]
