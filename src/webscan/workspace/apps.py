from django.apps import AppConfig


class WorkspaceConfig(AppConfig):
    name = "webscan.workspace"

    def ready(self):
        from . import audit  # noqa: F401
