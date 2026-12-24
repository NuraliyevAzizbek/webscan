"""Optional CLI entry points for the local Django workspace."""

import getpass
import importlib.util
import json
import os
import secrets
from pathlib import Path

import typer

workspace = typer.Typer(help="Manage and serve the authenticated local workspace.", no_args_is_help=True)
DEFAULT_DATABASE = Path("webscan-workspace") / "workspace.sqlite3"


def _bootstrap(database: Path, initialize: bool = False) -> None:
    if not importlib.util.find_spec("django") or not importlib.util.find_spec("rest_framework"):
        raise ValueError('Install the optional "webscan[workspace]" dependencies.')
    if database.is_symlink():
        raise ValueError("The workspace database cannot be a symbolic link.")
    path = database.resolve()
    if initialize:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.touch(mode=0o600, exist_ok=True)
    elif not path.is_file():
        raise ValueError("Run webscan workspace init first.")

    key = path.with_suffix(path.suffix + ".key")
    if key.is_symlink():
        raise ValueError("The workspace key cannot be a symbolic link.")
    if initialize:
        try:
            with open(key, "x", encoding="ascii", opener=_private_opener) as stream:
                stream.write(secrets.token_urlsafe(48))
        except FileExistsError:
            pass
    with key.open("r", encoding="ascii") as stream:
        secret = stream.read(200).strip()
    if len(secret) < 50 or not all(
        character.isascii() and (character.isalnum() or character in "-_") for character in secret
    ):
        raise ValueError("The workspace key is invalid.")
    os.environ["DJANGO_SETTINGS_MODULE"] = "webscan.workspace.settings"
    os.environ["WEBSCAN_WORKSPACE_DB"] = str(path)
    os.environ["WEBSCAN_WORKSPACE_KEY"] = secret
    import django

    django.setup()


def _private_opener(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


def _prepare(database: Path, initialize: bool = False) -> None:
    try:
        _bootstrap(database, initialize=initialize)
    except (OSError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1) from error


@workspace.command()
def init(database: Path = typer.Option(DEFAULT_DATABASE, "--db")) -> None:
    """Create the database and apply versioned SQLite migrations."""
    _prepare(database, initialize=True)
    from django.core.management import call_command

    call_command("migrate", interactive=False)
    typer.echo(f"Workspace initialized at {database}.")


@workspace.command("create-user")
def create_user(username: str, database: Path = typer.Option(DEFAULT_DATABASE, "--db")) -> None:
    """Create an ordinary local workspace account using a hidden password prompt."""
    _prepare(database)
    from django.contrib.auth import get_user_model, password_validation
    from django.core.exceptions import ValidationError
    from django.db import IntegrityError

    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat password: "):
        typer.echo("Passwords differ.", err=True)
        raise typer.Exit(code=1)
    model = get_user_model()
    user = model(username=username)
    try:
        user.full_clean(exclude=["password"])
        password_validation.validate_password(password, user)
        user.set_password(password)
        user.save()
    except (IntegrityError, ValidationError) as error:
        message = (
            " ".join(error.messages) if isinstance(error, ValidationError) else "Username already exists."
        )
        typer.echo(message, err=True)
        raise typer.Exit(code=1) from error
    typer.echo("Workspace account created.")


@workspace.command()
def serve(
    database: Path = typer.Option(DEFAULT_DATABASE, "--db"),
    port: int = typer.Option(8766, "--port", min=1024, max=65535),
    enable_local_lab: bool = typer.Option(
        False, "--enable-local-lab", help="Explicitly enable bounded loopback lab assessments."
    ),
) -> None:
    """Serve the dashboard on the loopback address only."""
    _prepare(database)
    from django.core.management import call_command

    from .lab_views import configure_lab_service

    configure_lab_service(enable_local_lab, port)
    if enable_local_lab:
        typer.echo("Local lab mode enabled. Only explicitly scoped fixed loopback roots can be assessed.")
    try:
        call_command("runserver", f"127.0.0.1:{port}", use_reloader=False)
    finally:
        configure_lab_service(False, port)


@workspace.command()
def work(
    database: Path = typer.Option(DEFAULT_DATABASE, "--db"),
    once: bool = typer.Option(False, "--once", help="Process at most one offline job."),
) -> None:
    """Run the local offline assessment worker."""
    from signal import SIGINT, SIGTERM, signal
    from time import sleep

    _prepare(database)
    from django.db import OperationalError

    from .jobs import run_next

    stopping = False

    def stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    def stopping_requested():
        return stopping

    previous = {kind: signal(kind, stop) for kind in (SIGINT, SIGTERM)}
    try:
        while not stopping:
            try:
                processed = run_next(stopping_requested)
            except OperationalError:
                if once:
                    typer.echo("Workspace busy or uninitialized. Run workspace init or retry.", err=True)
                    raise typer.Exit(code=1) from None
                sleep(1)
                continue
            if once:
                return
            if not processed:
                sleep(0.5)
        typer.echo("Worker stopped.")
    finally:
        for kind, handler in previous.items():
            signal(kind, handler)


def _backup_command(action, *arguments) -> None:
    import sqlite3

    try:
        action(*arguments)
    except (ValueError, sqlite3.DatabaseError, OSError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1) from error


@workspace.command()
def backup(destination: Path, database: Path = typer.Option(DEFAULT_DATABASE, "--db")) -> None:
    """Create a validated workspace backup in a new directory."""
    from .backup import create_backup

    _backup_command(create_backup, database, destination)
    typer.echo("Workspace backup created. Preserve the original key separately.")


@workspace.command("validate-backup")
def validate_backup_command(directory: Path, key: Path | None = typer.Option(None, "--key")) -> None:
    """Verify a workspace backup and its migration level."""
    from .backup import validate_backup

    _backup_command(validate_backup, directory, key)
    typer.echo("Workspace backup validated.")


@workspace.command()
def restore(directory: Path, destination: Path, key: Path = typer.Option(..., "--key")) -> None:
    """Restore into a new directory using the original workspace key."""
    from .backup import restore_backup

    _backup_command(restore_backup, directory, key, destination)
    typer.echo(f"Workspace restored at {destination / 'workspace.sqlite3'}. Run workspace init before use.")


@workspace.command("retention-plan")
def retention_plan(
    project: int = typer.Option(..., "--project", min=1, max=10**18 - 1),
    days: int = typer.Option(90, "--days", min=1, max=3650),
    database: Path = typer.Option(DEFAULT_DATABASE, "--db"),
    backups: list[Path] | None = typer.Option(None, "--backup", help="Inspect an explicit backup directory."),
) -> None:
    """Show a read-only retention plan using local database access."""
    import json
    import sqlite3

    _prepare(database)
    from django.db import OperationalError

    from .models import Project
    from .retention import preview, preview_backups

    try:
        if not Project.objects.filter(pk=project).exists():
            raise ValueError("Project is unavailable.")
        if backups and len(backups) > 20:
            raise ValueError("Supply at most 20 explicit backup directories.")
        result = preview(project, days, confirmable=True)
        result["backups"] = preview_backups(backups or [], days)
    except (OSError, ValueError, OperationalError, sqlite3.DatabaseError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1) from error
    typer.echo(json.dumps(result, indent=2))


@workspace.command("retention-apply")
def retention_apply(
    project: int = typer.Option(..., "--project", min=1, max=10**18 - 1),
    confirm: str = typer.Option(..., "--confirm", help="Confirmation from a reviewed retention-plan."),
    database: Path = typer.Option(DEFAULT_DATABASE, "--db"),
) -> None:
    """Apply a reviewed plan after verifying the current project owner's password."""
    import json

    _prepare(database)
    from django.contrib.auth import authenticate
    from django.db import OperationalError

    from .models import Project
    from .retention import apply

    owner_name = Project.objects.filter(pk=project).values_list("owner__username", flat=True).first()
    if owner_name is None:
        typer.echo("Project is unavailable.", err=True)
        raise typer.Exit(code=1)
    owner = authenticate(username=owner_name, password=getpass.getpass("Project owner password: "))
    if owner is None:
        typer.echo("Current project owner authorization is required.", err=True)
        raise typer.Exit(code=1)
    try:
        result = apply(project, owner, confirm)
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1) from error
    except OperationalError as error:
        typer.echo("Workspace busy or schema unavailable. Review a new plan before retrying.", err=True)
        raise typer.Exit(code=1) from error
    typer.echo(json.dumps(result, indent=2))


def authorized_import_target(database: Path, target_id: int, username: str):
    """Authenticate an explicit local CLI user before importing into a scoped target."""
    _prepare(database)
    from django.contrib.auth import authenticate
    from django.db import DatabaseError

    from .access import ANALYZE, targets_for
    from .models import Target

    try:
        actor = authenticate(username=username, password=getpass.getpass("Workspace password: "))
        if actor is None:
            raise ValueError("Workspace authentication failed.")
        target = (
            targets_for(Target.objects.select_related("project__configuration"), actor, ANALYZE)
            .filter(pk=target_id)
            .first()
        )
        if target is None:
            raise ValueError("Target is unavailable for this account.")
        scope = target.project.configuration.allowed_origins
        if scope and target.origin not in scope:
            raise ValueError("Target is outside the current project scope.")
        return target, actor
    except DatabaseError as error:
        raise ValueError("Workspace database is busy or unavailable.") from error


def authorized_native_target(database: Path, target_id: int, username: str, url: str):
    """Reject a mismatching saved target before any native HTTP/TLS request."""
    target, actor = authorized_import_target(database, target_id, username)
    from django.conf import settings

    from .privacy import target_identity

    if target.identity != target_identity(url, settings.SECRET_KEY):
        raise ValueError("The URL does not match the selected saved workspace target.")
    return target, actor


def import_local_snapshot(
    target,
    actor,
    source: str,
    content: bytes,
    *,
    require_explicit_scope=False,
    local_lab_mode=None,
):
    """Reuse the workspace importer and enforce project permissions."""
    from django.contrib.auth import get_user_model
    from django.db import DatabaseError

    from .access import ANALYZE, targets_for
    from .models import Target
    from .services import import_snapshot

    try:
        actor = get_user_model().objects.filter(pk=actor.pk, is_active=True).first()
        if actor is None:
            raise ValueError("Workspace account is unavailable.")
        current = (
            targets_for(Target.objects.select_related("project__configuration"), actor, ANALYZE)
            .filter(pk=target.pk)
            .first()
        )
        if current is None:
            raise ValueError("Target is unavailable for this account.")
        scope = current.project.configuration.allowed_origins
        if scope and current.origin not in scope:
            raise ValueError("Target is outside the current project scope.")
        return import_snapshot(
            current,
            source,
            content,
            actor=actor,
            require_explicit_scope=require_explicit_scope,
            local_lab_mode=local_lab_mode,
        )
    except DatabaseError as error:
        raise ValueError("Workspace database is busy or unavailable.") from error


@workspace.command("import-report")
def import_report(
    source_file: Path,
    source: str = typer.Option(..., "--source"),
    target: int = typer.Option(..., "--target", min=1),
    username: str = typer.Option(..., "--username"),
    database: Path = typer.Option(DEFAULT_DATABASE, "--db"),
) -> None:
    """Import an existing report directly into an authenticated workspace (no network requests)."""
    from webscan.reporting.sources import REPORT_LOADERS

    try:
        if source not in REPORT_LOADERS:
            raise ValueError("Unsupported report source.")
        row, actor = authorized_import_target(database, target, username)
        from .services import MAX_IMPORT

        if not source_file.is_file():
            raise ValueError("Report must be a regular local file.")
        with source_file.open("rb") as stream:
            content = stream.read(MAX_IMPORT + 1)
        scan, created = import_local_snapshot(row, actor, source, content)
        typer.echo(f"{'Imported' if created else 'Existing'} scan {scan.pk}.")
    except (OSError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1) from error


@workspace.command("import-batch")
def import_batch(
    source_files: list[Path] = typer.Argument(..., help="One to twenty explicitly selected local reports."),
    source: str = typer.Option(..., "--source"),
    target: int = typer.Option(..., "--target", min=1),
    username: str = typer.Option(..., "--username"),
    database: Path = typer.Option(DEFAULT_DATABASE, "--db"),
) -> None:
    """Authenticate once and import multiple reports for the same saved target."""
    from webscan.reporting.sources import REPORT_LOADERS

    try:
        if source not in REPORT_LOADERS or not 1 <= len(source_files) <= 20:
            raise ValueError("Choose a supported source and between 1 and 20 files.")
        row, actor = authorized_import_target(database, target, username)
        from .services import MAX_IMPORT
    except (OSError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(code=1) from error

    results = []
    failed = 0
    for index, path in enumerate(source_files, 1):
        try:
            if not path.is_file():
                raise ValueError("Report must be a regular local file.")
            with path.open("rb") as stream:
                content = stream.read(MAX_IMPORT + 1)
            scan, created = import_local_snapshot(row, actor, source, content)
            results.append({"index": index, "id": scan.pk, "status": "IMPORTED" if created else "EXISTING"})
        except (OSError, ValueError):
            failed += 1
            results.append({"index": index, "status": "FAILED"})
    typer.echo(json.dumps({"results": results, "failed": failed}, indent=2))
    if failed:
        raise typer.Exit(code=1)


@workspace.command("import-manifest")
def import_manifest(
    manifest: Path,
    target: int = typer.Option(..., "--target", min=1),
    username: str = typer.Option(..., "--username"),
    database: Path = typer.Option(DEFAULT_DATABASE, "--db"),
) -> None:
    """Import explicit mixed-format local manifests, with per-file results."""
    from webscan.reporting.sources import REPORT_LOADERS
    from webscan.utils.report_input import unique_report_fields

    try:
        if not manifest.is_file():
            raise ValueError("Expected a regular manifest file.")
        with manifest.open("rb") as stream:
            content = stream.read(65537)
        if len(content) > 65536:
            raise ValueError("Manifest exceeds 64 KiB.")
        entries = json.loads(content, object_pairs_hook=unique_report_fields)
        if not isinstance(entries, list) or not 1 <= len(entries) <= 20:
            raise ValueError("Manifest must be an array of 1–20 objects.")
        base = manifest.resolve().parent
        paths = []
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"source", "path"}:
                raise ValueError("Every entry must have source and path.")
            source, relative = entry["source"], entry["path"]
            if not isinstance(source, str) or source not in REPORT_LOADERS or not isinstance(relative, str):
                raise ValueError("Unsupported source or invalid path.")
            path = Path(relative)
            if path.is_absolute() or ".." in path.parts or not relative or len(relative) > 512:
                raise ValueError("Use bounded relative paths within the manifest directory.")
            resolved = (base / path).resolve()
            if not resolved.is_relative_to(base):
                raise ValueError("Manifest path escapes the directory.")
            paths.append((source, resolved))
        row, actor = authorized_import_target(database, target, username)
        from .services import MAX_IMPORT
    except (ValueError, OSError, RuntimeError, RecursionError) as error:
        typer.echo("Invalid or unavailable manifest, source, path or workspace target.", err=True)
        raise typer.Exit(code=1) from error

    results = []
    for index, (source, path) in enumerate(paths, 1):
        try:
            if not path.is_file():
                raise ValueError("Report must be a regular local file.")
            with path.open("rb") as stream:
                content = stream.read(MAX_IMPORT + 1)
            scan, created = import_local_snapshot(row, actor, source, content)
            results.append(
                {
                    "index": index,
                    "id": scan.pk,
                    "source": source,
                    "status": "IMPORTED" if created else "EXISTING",
                }
            )
        except (OSError, ValueError):
            results.append({"index": index, "status": "FAILED"})
    failed = sum(item["status"] == "FAILED" for item in results)
    typer.echo(json.dumps({"results": results, "failed": failed}, indent=2))
    if failed:
        raise typer.Exit(code=1)
