"""Create and validate private, non-overwriting SQLite workspace backups."""

import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

from webscan.utils.report_input import unique_report_fields

_MAX_MANIFEST = 4096
_SUPPORTED_SCHEMAS = {
    ("0001_initial",),
    ("0001_initial", "0002_advanced_workspace"),
    ("0001_initial", "0002_advanced_workspace", "0003_remediation"),
    ("0001_initial", "0002_advanced_workspace", "0003_remediation", "0004_query_indexes"),
}


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        return digest.hexdigest()


def _regular(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular file, without symbolic links.")


def _key(path: Path) -> bytes:
    _regular(path)
    with path.open("rb") as stream:
        value = stream.read(201)
    if not re.fullmatch(rb"[A-Za-z0-9_-]{50,200}\s*", value) or len(value) > 200:
        raise ValueError("The workspace key is invalid.")
    return value.strip()


def _read_database(path: Path) -> sqlite3.Connection:
    _regular(path)
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)


def _schema(path: Path) -> tuple[str, ...]:
    with closing(_read_database(path)) as connection:
        if (
            connection.execute("PRAGMA quick_check").fetchone() != ("ok",)
            or connection.execute("PRAGMA foreign_key_check").fetchone() is not None
        ):
            raise ValueError("Backup failed SQLite integrity validation.")
        rows = tuple(
            row[0]
            for row in connection.execute(
                "SELECT name FROM django_migrations WHERE app = ? ORDER BY name", ("workspace",)
            )
        )
    if rows not in _SUPPORTED_SCHEMAS:
        raise ValueError("Workspace schema is unsupported by this release.")
    return rows


def _private_file(path: Path, data: bytes = b"") -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(data)


def _manifest_signature(manifest: dict, key: bytes) -> str:
    fields = {name: value for name, value in manifest.items() if name != "signature"}
    payload = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(key, b"webscan-backup-v1:" + payload, hashlib.sha256).hexdigest()


def create_backup(database: Path, destination: Path) -> None:
    """Copy a consistent, validated snapshot to a new private directory."""
    key = _key(database.with_suffix(database.suffix + ".key"))
    destination.mkdir(mode=0o700)
    try:
        copy = destination / "workspace.sqlite3"
        _private_file(copy)
        with closing(_read_database(database)) as source, closing(sqlite3.connect(copy)) as target:
            source.backup(target)
            target.execute("PRAGMA journal_mode = DELETE")
        manifest = {
            "format": 1,
            "schema": list(_schema(copy)),
            "size": copy.stat().st_size,
            "sha256": _digest(copy),
            "key_sha256": hashlib.sha256(key).hexdigest(),
        }
        manifest["signature"] = _manifest_signature(manifest, key)
        _private_file(destination / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())
        validate_backup(destination)
    except (Exception, KeyboardInterrupt):
        shutil.rmtree(destination)
        raise


def validate_backup(folder: Path, key_file: Path | None = None) -> dict:
    """Check the manifest, contents and supported Django migration level."""
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Expected a backup directory.")
    manifest_path = folder / "manifest.json"
    _regular(manifest_path)
    with manifest_path.open("rb") as stream:
        data = stream.read(_MAX_MANIFEST + 1)
    try:
        if len(data) > _MAX_MANIFEST:
            raise ValueError
        manifest = json.loads(data, object_pairs_hook=unique_report_fields)
        if (
            not isinstance(manifest, dict)
            or type(manifest.get("format")) is not int
            or manifest["format"] != 1
            or type(manifest.get("size")) is not int
            or not all(
                isinstance(manifest.get(k), str) and re.fullmatch("[0-9a-f]{64}", manifest[k])
                for k in ("sha256", "key_sha256", "signature")
            )
        ):
            raise ValueError
    except (ValueError, RecursionError) as error:
        raise ValueError("Backup manifest is invalid.") from error
    if key_file is not None:
        key = _key(key_file)
        if not hmac.compare_digest(hashlib.sha256(key).hexdigest(), manifest["key_sha256"]):
            raise ValueError("The original workspace key does not match the backup.")
        if not hmac.compare_digest(_manifest_signature(manifest, key), manifest["signature"]):
            raise ValueError("Backup manifest signature is invalid.")
    database = folder / "workspace.sqlite3"
    _regular(database)
    if any(os.path.lexists(str(database) + suffix) for suffix in ("-wal", "-shm", "-journal")):
        raise ValueError("A backup must not contain SQLite sidecar files.")
    if database.stat().st_size != manifest["size"] or _digest(database) != manifest["sha256"]:
        raise ValueError("Backup size or digest does not match the manifest.")
    if list(_schema(database)) != manifest.get("schema"):
        raise ValueError("Backup schema differs from the manifest.")
    return manifest


def restore_backup(folder: Path, key_file: Path, destination: Path) -> None:
    """Restore to a new directory and expire inherited sessions and queued work."""
    manifest = validate_backup(folder, key_file)
    key = _key(key_file)
    if not hmac.compare_digest(hashlib.sha256(key).hexdigest(), manifest["key_sha256"]):
        raise ValueError("The workspace key changed during restore.")
    destination.mkdir(mode=0o700)
    try:
        copy = destination / "workspace.sqlite3"
        _private_file(copy)
        with (folder / "workspace.sqlite3").open("rb") as source, copy.open("wb") as target:
            shutil.copyfileobj(source, target)
        if _digest(copy) != manifest["sha256"]:
            raise ValueError("The backup changed during restore.")
        schema = _schema(copy)
        with closing(sqlite3.connect(copy)) as connection, connection:
            connection.execute("DELETE FROM django_session")
            if "0002_advanced_workspace" in schema:
                connection.execute("""
                    UPDATE workspace_assessmentjob
                    SET state = 'CANCELLED', declarations = '', cancel_requested = 1,
                        completed_at = CURRENT_TIMESTAMP, error_code = 'RESTORED'
                    WHERE state IN ('PENDING', 'RUNNING')
                """)
        _schema(copy)
        _private_file(destination / "workspace.sqlite3.key", key)
    except (Exception, KeyboardInterrupt):
        shutil.rmtree(destination)
        raise
