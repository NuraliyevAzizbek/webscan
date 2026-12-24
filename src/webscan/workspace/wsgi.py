"""Application factory for the local container runtime."""

import os
from pathlib import Path

from .commands import _bootstrap


def create_application():
    """Load the private key from the database directory and require the current schema."""
    _bootstrap(Path(os.environ.get("WEBSCAN_LOCAL_DATABASE", "/data/workspace.sqlite3")))
    from django.apps import apps
    from django.core.wsgi import get_wsgi_application
    from django.db import connection
    from django.db.migrations.executor import MigrationExecutor

    executor = MigrationExecutor(connection)
    executor.loader.check_consistent_history(connection)
    targets = executor.loader.graph.leaf_nodes()
    if executor.migration_plan(targets) or not set(executor.loader.applied_migrations).issubset(
        executor.loader.disk_migrations
    ):
        raise RuntimeError(f"Run webscan workspace init for {apps.get_app_config('workspace').verbose_name}.")
    return get_wsgi_application()
