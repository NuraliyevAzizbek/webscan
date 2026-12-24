import os
import secrets
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("django")
pytest.importorskip("rest_framework")


@pytest.fixture(scope="session")
def workspace_db(tmp_path_factory):
    import django
    from django.core.management import call_command

    database = tmp_path_factory.mktemp("django-workspace") / "test.sqlite3"
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("DJANGO_SETTINGS_MODULE", "webscan.workspace.settings")
        patch.setenv("WEBSCAN_WORKSPACE_DB", str(database))
        patch.setenv("WEBSCAN_WORKSPACE_KEY", secrets.token_urlsafe(48))
        django.setup()
        call_command("migrate", interactive=False, verbosity=0)
        yield database


@pytest.fixture
def clients(workspace_db):
    from django.contrib.auth import get_user_model
    from django.test import Client

    users = get_user_model()
    first = Client(HTTP_HOST="127.0.0.1")
    second = Client(HTTP_HOST="127.0.0.1")
    first.force_login(users.objects.create_user(username="first-" + secrets.token_hex(4)))
    second.force_login(users.objects.create_user(username="second-" + secrets.token_hex(4)))
    return first, second


def _project(client, name, scope=None):
    response = client.post(
        "/api/projects/", data={"name": name, "allowed_origins": scope or []}, content_type="application/json"
    )
    assert response.status_code == 201, response.content
    return response.json()["id"]


def _target(client, project, url="https://example.test/profile?token=DO-NOT-PERSIST"):
    result = client.post(
        "/api/targets/",
        data={"project": project, "label": "Profile", "url": url},
        content_type="application/json",
    )
    assert result.status_code == 201, result.content
    return result.json()["id"]


def _document(*, concern=True, started=None):
    from webscan.core.models import Finding, ScanReport, Severity, Status
    from webscan.reporting.scan_report import OutputFormat, render_report

    origin = "https://example.test/profile?token=DO-NOT-PERSIST"
    report = ScanReport(
        target=origin,
        final_url=origin,
        http_status=200,
        started_at=(started or datetime.now(timezone.utc)).isoformat(),
        duration_seconds=0.25,
        modules=["headers"],
        errors=["Authorization: Bearer DO-NOT-PERSIST"],
        limitations=[],
        module_coverage={"headers": "COMPLETED - private DO-NOT-PERSIST"},
        dataset_complete=True,
        source="native",
        findings=[
            Finding(
                module="Security Headers",
                target=origin,
                check_id="HDR-003",
                title="DO-NOT-PERSIST",
                severity=Severity.MEDIUM if concern else Severity.INFO,
                status=Status.WARNING if concern else Status.PASS,
                description="DO-NOT-PERSIST",
                evidence="Cookie: secret=DO-NOT-PERSIST",
                recommendation="DO-NOT-PERSIST",
                scanner_key="headers",
            )
        ],
    )
    return render_report(report, OutputFormat.JSON).encode("utf-8")


def _upload(client, target, content=None, source="webscan"):
    from django.core.files.uploadedfile import SimpleUploadedFile

    return client.post(
        "/api/reports/import/",
        {
            "target": target,
            "source": source,
            "file": SimpleUploadedFile(
                "../../would-be-report.json", content if content is not None else _document()
            ),
        },
    )


def test_workspace_access_scope_and_redacted_exports(clients, workspace_db):
    from django.test import Client

    owner, other = clients
    project = _project(owner, "private", ["https://example.test"])
    target = _target(owner, project)
    response = owner.post(
        "/api/targets/",
        {"project": project, "label": "Excluded", "url": "https://outside.test"},
        content_type="application/json",
    )
    assert response.status_code == 400
    payload = _document()
    response = _upload(owner, target, payload)
    assert response.status_code == 201, response.content
    scan = response.json()["id"]
    duplicate = _upload(owner, target, payload)
    assert duplicate.status_code == 200 and duplicate.json()["id"] == scan
    assert _upload(other, target, payload).status_code == 404
    assert other.get(f"/api/projects/{project}/").status_code == 404
    assert other.get(f"/api/scans/{scan}/report/").status_code == 404
    assert other.get("/api/findings/").json()["count"] == 0
    assert Client(HTTP_HOST="127.0.0.1").get("/api/scans/").status_code == 403

    for output in ("json", "csv", "html", "pdf"):
        exported = owner.get(f"/api/scans/{scan}/report/?format={output}")
        assert exported.status_code == 200, exported.content
        assert exported["Content-Disposition"].startswith("attachment;")
        assert b"DO-NOT-PERSIST" not in exported.content
    exported = owner.get(f"/api/scans/{scan}/report/").json()
    assert exported["source"] == "imported:webscan"
    assert exported["target"] == "https://example.test"
    assert b"DO-NOT-PERSIST" not in workspace_db.read_bytes()
    assert owner.get(f"/api/scans/?target={target}").json()["results"][0]["errors"] == 1
    row = owner.get(f"/api/findings/?target={target}&severity=medium&sort=severity").json()["results"][0]
    assert row["check_id"] == "HDR-003" and row["references"]
    assert other.get(f"/api/findings/{row['id']}/history/").status_code == 404


def test_review_history_comparison_and_reopened(clients):
    owner, _ = clients
    project = _project(owner, "timeline")
    target = _target(owner, project)
    current = datetime.now(timezone.utc)
    initial = _upload(owner, target, _document(started=current - timedelta(minutes=10))).json()["id"]
    clean = _upload(owner, target, _document(concern=False, started=current - timedelta(minutes=5))).json()[
        "id"
    ]
    changes = owner.get(f"/api/compare/?before={initial}&after={clean}").json()["changes"]
    assert changes[0]["status"] == "NO_LONGER_OBSERVED"
    filtered = owner.get(f"/api/v1/compare/?before={initial}&after={clean}&status=ADDED").json()
    assert filtered == {"changes": [], "counts": {"NO_LONGER_OBSERVED": 1}}
    row = owner.get(f"/api/findings/?target={target}").json()["results"][0]
    found = row["id"]
    updated = owner.patch(f"/api/findings/{found}/", {"state": "RESOLVED"}, content_type="application/json")
    assert updated.json()["state"] == "RESOLVED"
    older = _upload(owner, target, _document(started=current - timedelta(days=1)))
    assert older.status_code == 201
    assert owner.get(f"/api/findings/{found}/").json()["state"] == "RESOLVED"
    newer = _upload(owner, target)
    assert newer.status_code == 201
    assert owner.get(f"/api/findings/{found}/").json()["state"] == "REOPENED"
    assert owner.get(f"/api/findings/{found}/history/").json()["count"] == 3


def test_csrf_login_dashboard_and_health(workspace_db):
    from django.contrib.auth import get_user_model
    from django.test import Client

    username = "csrf-" + secrets.token_hex(4)
    get_user_model().objects.create_user(username=username, password="fixture-password-9857")
    client = Client(enforce_csrf_checks=True, HTTP_HOST="127.0.0.1")
    assert client.get("/").status_code == 302
    assert client.get("/api/health/").json() == {"status": "ready"}
    assert client.get("/api/health/", HTTP_HOST="outside.test").status_code == 400
    login_page = client.get("/login/")
    assert login_page["Referrer-Policy"] == "same-origin"
    token = client.cookies["webscan_workspace_csrf"].value
    response = client.post(
        "/login/", {"username": username, "password": "fixture-password-9857", "csrfmiddlewaretoken": token}
    )
    assert response.status_code == 302
    home = client.get("/")
    assert b"Scan comparison" in home.content
    assert "frame-ancestors 'none'" in home["Content-Security-Policy"]
    assert client.get("/assets/workspace.js").status_code == 200
    assert client.get("/assets/settings.py").status_code == 404
    assert client.post("/api/projects/", {"name": "csrf"}, content_type="application/json").status_code == 403
    token = client.cookies["webscan_workspace_csrf"].value
    result = client.post(
        "/api/projects/", {"name": "csrf"}, content_type="application/json", HTTP_X_CSRFTOKEN=token
    )
    assert result.status_code == 201
    overview = client.get("/api/overview/").json()
    assert overview["projects"] == 1 and overview["scans"] == 0


def test_malformed_or_cross_origin_report_leaves_no_rows(clients):
    client, _ = clients
    target = _target(client, _project(client, "invalid documents"))
    assert _upload(client, target, b"{").status_code == 400
    assert _upload(client, target, _document().replace(b"example.test", b"outside.test")).status_code == 400
    assert _upload(client, target, b'{"source":"a","source":"b"}').status_code == 400
    assert client.get(f"/api/scans/?target={target}").json()["count"] == 0


def test_sqlmap_import_preserves_source_observation_instead_of_open_concern(clients):
    claim = (
        b"Target URL,Place,Parameter,Technique(s),Note(s)\n"
        b"https://example.test/path?token=DO-NOT-PERSIST,GET,id,B,false positive\n"
    )
    client, _ = clients
    target = _target(client, _project(client, "tool import"))
    result = _upload(client, target, claim, source="sqlmap")
    assert result.status_code == 201
    saved = client.get(f"/api/scans/{result.json()['id']}/report/").json()
    assert saved["source"] == "imported:sqlmap"
    assert saved["findings"][0]["status"] == "OBSERVED"
    assert client.get(f"/api/findings/?target={target}").json()["count"] == 0


def test_workspace_migration_state(workspace_db):
    from django.core.management import call_command
    from django.db import connection
    from django.db.migrations.recorder import MigrationRecorder

    call_command("migrate", interactive=False, verbosity=0)
    assert ("workspace", "0001_initial") in MigrationRecorder(connection).applied_migrations()
    with connection.cursor() as cursor:
        assert cursor.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def test_workspace_rejects_body_limit_before_multipart_parser(clients):
    owner, _ = clients
    oversized = owner.generic(
        "POST",
        "/api/reports/import/",
        b"not multipart",
        content_type="multipart/form-data",
        CONTENT_LENGTH=str(3 * 1024 * 1024),
    )
    assert oversized.status_code == 413


def _job_upload(
    client,
    target,
    content=b'<script src="http://private.test/hide?q=CAPTURE_SECRET"></script>',
    *,
    module="html",
    deadline=5,
):
    from django.core.files.uploadedfile import SimpleUploadedFile

    return client.post(
        "/api/jobs/",
        {
            "target": target,
            "module": module,
            "timeout_seconds": deadline,
            "file": SimpleUploadedFile("capture.html", content),
        },
    )


def _active_account(client):
    from django.contrib.auth import get_user_model

    account = int(client.session["_auth_user_id"])
    return get_user_model().objects.get(pk=account)


def _grant(client, project, member, role):
    return client.post(
        f"/api/projects/{project}/members/",
        {"username": member.username, "role": role},
        content_type="application/json",
    )


def test_project_role_boundaries_and_review_audit(clients):
    from webscan.workspace.models import AuditEvent, FindingRecord

    owner, member_client = clients
    member = _active_account(member_client)
    member_project = _project(member_client, "Member's private project")
    project = _project(owner, "Explicit access")
    target = _target(owner, project)
    assert _upload(owner, target).status_code == 201
    finding = FindingRecord.objects.get(target_id=target).pk
    url = f"/api/findings/{finding}/"
    assert _grant(owner, project, member, "VIEWER").status_code == 201
    assert member_client.get(url).status_code == 200
    assert owner.get(f"/api/projects/{member_project}/").status_code == 404
    assert _upload(member_client, target).status_code == 404
    assert _job_upload(member_client, target).status_code == 404
    assert member_client.patch(url, {"state": "RESOLVED"}, content_type="application/json").status_code == 404
    assert _grant(member_client, project, _active_account(owner), "ADMIN").status_code == 404
    assert _grant(owner, project, member, "REVIEWER").status_code == 200
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert (
        member_client.patch(url, {"cvss_vector": vector}, content_type="application/json").status_code == 400
    )
    assert (
        member_client.patch(
            url, {"reviewer_note": "password: unsafe"}, content_type="application/json"
        ).status_code
        == 400
    )
    review = member_client.patch(
        url,
        {
            "state": "IN_REVIEW",
            "cvss_vector": vector,
            "assignee": member.pk,
            "reviewer_note": "Reviewed the impact assumptions",
            "severity": "LOW",
        },
        content_type="application/json",
    )
    assert review.status_code == 200, review.content
    assert review.json()["cvss"]["score"] == "9.8"
    assert review.json()["severity"] == "MEDIUM"
    event = AuditEvent.objects.get(project_id=project, action="FINDING_REVIEWED")
    assert event.details == {
        "after": "IN_REVIEW",
        "before": "OPEN",
        "score_after": "9.8",
        "assignee_before": None,
        "assignee_after": member.pk,
        "score_before": None,
    }
    assert member_client.get(url + "reviews/").json()["results"][0]["action"] == "FINDING_REVIEWED"
    assert member_client.get(f"/api/audit/?project={project}").json()["count"] == 0
    assert b"FINDING_REVIEWED" in owner.get(f"/api/audit/?project={project}&format=csv").content
    assert _grant(owner, project, member, "ADMIN").status_code == 200
    assert member_client.get(f"/api/projects/{project}/members/").json()["count"] == 1
    assert _grant(member_client, project, member, "ADMIN").status_code == 404
    assert owner.delete(f"/api/projects/{project}/members/{member.pk}/").status_code == 204
    assert member_client.get(url).status_code == 404
    assert FindingRecord.objects.get(pk=finding).assignee_id is None


def test_offline_job_real_worker_and_zero_raw_capture(clients):
    from webscan.workspace.jobs import run_next
    from webscan.workspace.models import AssessmentJob, Report

    owner, outsider = clients
    project = _project(owner, "Worker integration", ["https://example.test"])
    target = _target(owner, project)
    assert _job_upload(owner, target, deadline=31).status_code == 400
    assert _job_upload(owner, target, module="tls").status_code == 400
    assert _job_upload(owner, target, b" " * (128 * 1024 + 1)).status_code == 400
    assert _job_upload(owner, target, b"\xff").status_code == 400
    html = (
        b'<script src="http://private.test/hide?q=CAPTURE_SECRET"></script>'
        b'<form action="http://example.test/credentials"><input name="u" type="password" value="RAW_VALUE"></form>'
        b'<script>const raw = "RAW_SCRIPT";</script>'
    )
    queued = _job_upload(owner, target, html)
    assert queued.status_code == 202, queued.content
    job_id = queued.json()["id"]
    url = f"/api/jobs/{job_id}/"
    assert queued.json()["state"] == "PENDING"
    pending = AssessmentJob.objects.get(pk=job_id)
    assert "resource-" in pending.declarations
    assert not any(
        marker in pending.declarations
        for marker in ("private.test", "CAPTURE_SECRET", "RAW_VALUE", "RAW_SCRIPT", "/credentials")
    )
    assert "declarations" not in queued.json()
    assert _job_upload(owner, target).status_code == 400
    assert outsider.get(url).status_code == 404
    assert outsider.post(url + "cancel/").status_code == 404
    assert run_next()
    job = owner.get(url).json()
    assert job["state"] == "COMPLETED", job
    assert job["scan"]
    assert not AssessmentJob.objects.get(pk=job_id).declarations
    report = Report.objects.get(scan_id=job["scan"]).document
    assert report["source"] == "native:offline-html"
    assert report["http_status"] is None
    assert "No network" in " ".join(report["limitations"])
    assert {"HTML-001", "HTML-004"} & {row["check_id"] for row in report["findings"]}
    assert all("CAPTURE_SECRET" not in str(item) for item in report["findings"])
    assert owner.get(f"/api/scans/{job['scan']}/report/?format=html").status_code == 200


def test_job_cancel_scope_change_and_latest_reports(clients):
    from webscan.workspace.jobs import run_next
    from webscan.workspace.models import AssessmentJob

    owner, other = clients
    project = _project(owner, "Scope changes")
    target = _target(owner, project)
    first = _job_upload(owner, target).json()["id"]
    assert owner.post(f"/api/jobs/{first}/cancel/").json()["state"] == "CANCELLED"
    assert AssessmentJob.objects.get(pk=first).declarations == ""
    next_id = _job_upload(owner, target).json()["id"]
    assert (
        owner.patch(
            f"/api/projects/{project}/",
            {"allowed_origins": ["https://other.test"]},
            content_type="application/json",
        ).status_code
        == 200
    )
    assert run_next()
    job = AssessmentJob.objects.get(pk=next_id)
    assert (job.state, job.error_code, job.declarations) == ("FAILED", "SCOPE_OR_ROLE_CHANGED", "")
    assert _job_upload(owner, target).status_code == 400
    assert other.get(f"/api/assets/{target}/").status_code == 404
    assert other.get(f"/api/portfolio/projects/{project}/").status_code == 404


def test_asset_inventory_and_portfolio_formats(clients):
    owner, _ = clients
    project = _project(owner, "Asset inventory")
    target = _target(owner, project, "http://127.0.0.1/")
    nmap = (
        b'<nmaprun scanner="nmap"><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
        b'<ports><port protocol="tcp" portid="443"><state state="open"/>'
        b'<service name="PRIVATE-VALUE"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
    )
    result = _upload(owner, target, nmap, "nmap")
    assert result.status_code == 201, result.content
    destination = f"/api/assets/{target}/"
    assert (
        owner.patch(destination, {"url": "http://outside.test"}, content_type="application/json").status_code
        == 400
    )
    assert (
        owner.patch(
            destination, {"asset_type": "SERVICE", "tags": ["internal"]}, content_type="application/json"
        ).status_code
        == 200
    )
    asset = owner.get(destination).json()
    assert asset["tags"] == ["internal"] and asset["asset_type"] == "SERVICE"
    assert asset["observations"] == [
        {
            "statement": "Nmap reported open 443/tcp.",
            "scan": result.json()["id"],
            "source": "nmap",
            "verified": False,
        }
    ]
    assert "PRIVATE-VALUE" not in str(asset)
    standards = owner.get("/api/standards/").json()
    assert len(standards["coverage"]) == 10
    assert standards["rules"]["HDR-001"]["asvs"] == ["v5.0.0-3.4.1"]
    assert next(row for row in standards["coverage"] if row["id"] == "A05:2025")["status"] == "NOT_TESTED"
    for output in ("json", "html", "csv", "pdf"):
        report = owner.get(f"/api/portfolio/assets/{target}/?profile=standards&format={output}")
        assert report.status_code == 200, report.content[:300]
        assert "attachment" in report["Content-Disposition"]
        if output == "json":
            assert report.json()["portfolio"]["asvs_version"] == "5.0.0"
            assert report.json()["portfolio"]["assessments"] == 1
    concern = _target(owner, project)
    assert _upload(owner, concern).status_code == 201
    technical = owner.get(f"/api/portfolio/projects/{project}/?profile=remediation").json()
    assert technical["portfolio"]["open_concerns"] == 1
    assert technical["portfolio"]["module_outcomes"]["headers"] == {"COMPLETED": 1}
    assert technical["portfolio"]["scan_errors"] == {"IMPORTED_SCAN_ERROR": 1}
    assert technical["findings"][0]["check_id"] == "HDR-003"


def test_workspace_backup_restore_and_tampering(workspace_db, clients, tmp_path):
    import sqlite3
    from contextlib import closing

    from webscan.workspace.backup import create_backup, restore_backup, validate_backup

    owner, _ = clients
    project = _project(owner, "Recovery")
    target = _target(owner, project)
    job = _job_upload(owner, target).json()["id"]
    backup = tmp_path / "backup"
    restored = tmp_path / "restored"
    key = workspace_db.with_suffix(".sqlite3.key")
    key.write_text(os.environ["WEBSCAN_WORKSPACE_KEY"])
    create_backup(workspace_db, backup)
    assert validate_backup(backup)["schema"][-1] == "0004_query_indexes"
    assert not (backup / "workspace.sqlite3.key").exists()
    wrong_key = tmp_path / "wrong.key"
    wrong_key.write_text(secrets.token_urlsafe(48))
    with pytest.raises(ValueError, match="does not match"):
        restore_backup(backup, wrong_key, restored)
    restore_backup(backup, key, restored)
    with closing(sqlite3.connect(restored / "workspace.sqlite3")) as connection:
        assert connection.execute("SELECT name FROM workspace_project WHERE id=?", (project,)).fetchone() == (
            "Recovery",
        )
        assert connection.execute(
            "SELECT state, declarations FROM workspace_assessmentjob WHERE id=?", (job,)
        ).fetchone() == ("CANCELLED", "")
        assert connection.execute("SELECT count(*) FROM django_session").fetchone() == (0,)
    with pytest.raises(FileExistsError):
        restore_backup(backup, key, restored)
    authenticated = validate_backup(backup, key)
    assert authenticated["signature"]
    manifest = backup / "manifest.json"
    original = manifest.read_text()
    manifest.write_text(original.replace(authenticated["signature"], "0" * 64))
    with pytest.raises(ValueError, match="signature"):
        validate_backup(backup, key)
    manifest.write_text(original)
    assert owner.post(f"/api/jobs/{job}/cancel/").status_code == 200
    with (backup / "workspace.sqlite3").open("ab") as stream:
        stream.write(b"tamper")
    with pytest.raises(ValueError, match="digest"):
        validate_backup(backup)


def test_worker_deadline_terminates_process(clients, monkeypatch):
    import subprocess
    import sys

    from webscan.workspace import jobs

    owner, _ = clients
    project = _project(owner, "Deadline")
    target = _target(owner, project)
    job = _job_upload(owner, target, deadline=1).json()["id"]
    popen = subprocess.Popen
    processes = []

    def slow_worker(_command, **kwargs):
        process = popen([sys.executable, "-c", "import time; time.sleep(10)"], **kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr(jobs.subprocess, "Popen", slow_worker)
    assert jobs.run_next()
    assert len(processes) == 1 and processes[0].poll() is not None
    result = owner.get(f"/api/jobs/{job}/").json()
    assert result["state"] == "FAILED"
    assert result["error_code"] == "DEADLINE_EXCEEDED"
    assert result["scan"] is None


def test_existing_workspace_schema_upgrades_with_saved_data(tmp_path):
    import subprocess
    import sys

    database = tmp_path / "upgrade.sqlite3"
    code = """
import django
from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor

django.setup()
call_command("migrate", "workspace", "0001", interactive=False, verbosity=0)
executor = MigrationExecutor(connection)
old = executor.loader.project_state([("workspace", "0001_initial")]).apps
account = old.get_model("auth", "User").objects.create(username="existing-owner")
project = old.get_model("workspace", "Project").objects.create(owner_id=account.pk, name="preserved")
old.get_model("workspace", "Configuration").objects.create(project_id=project.pk, allowed_origins=["https://example.test"])
target = old.get_model("workspace", "Target").objects.create(
    project_id=project.pk, label="existing-target", origin="https://example.test", identity="a" * 64,
)
call_command("migrate", interactive=False, verbosity=0)
from webscan.workspace.models import Target
result = Target.objects.get(pk=target.pk)
assert result.label == "existing-target" and result.asset_type == "WEB" and result.tags == []
assert result.project.configuration.allowed_origins == ["https://example.test"]
call_command("makemigrations", "workspace", check=True, dry_run=True, verbosity=0)
"""
    env = {
        **os.environ,
        "DJANGO_SETTINGS_MODULE": "webscan.workspace.settings",
        "WEBSCAN_WORKSPACE_DB": str(database),
        "WEBSCAN_WORKSPACE_KEY": secrets.token_urlsafe(48),
    }
    check = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, timeout=30)
    assert check.returncode == 0, check.stderr.decode()


def test_asset_technology_signatures_preserve_only_canonical_labels(clients):
    import json

    owner, _ = clients
    project = _project(owner, "Technology signals")
    target = _target(owner, project, "https://example.test/")
    source = json.dumps(
        [
            {
                "target": "https://example.test/",
                "plugins": {
                    "HTTPServer": {"string": ["not an Apache product, PRIVATE_HOST"]},
                    "Microsoft-IIS": {"version": ["10.0 PRIVATE_VERSION"]},
                },
            }
        ]
    ).encode()
    response = _upload(owner, target, source, "whatweb")
    assert response.status_code == 201, response.content
    inventory = owner.get(f"/api/assets/{target}/").json()
    assert [item["statement"] for item in inventory["observations"]] == ["Source technology labels: iis."]
    assert all(token not in str(inventory) for token in ("PRIVATE_HOST", "PRIVATE_VERSION", "Apache"))


def test_stale_jobs_and_partial_html_are_explicit(clients, monkeypatch):
    import subprocess

    from webscan.workspace.jobs import run_next
    from webscan.workspace.models import AssessmentJob, Report

    owner, _ = clients
    project = _project(owner, "Partial assessment")
    target = _target(owner, project)
    old_job = _job_upload(owner, target).json()["id"]
    AssessmentJob.objects.filter(pk=old_job).update(
        state="RUNNING", started_at=datetime.now(timezone.utc) - timedelta(minutes=3)
    )
    assert not run_next()
    old = owner.get(f"/api/jobs/{old_job}/").json()
    assert (old["state"], old["error_code"]) == ("FAILED", "WORKER_LOST")
    assert not AssessmentJob.objects.get(pk=old_job).declarations
    html = b'<img src="http://fixture.test/image">' * 401
    current = _job_upload(owner, target, html).json()
    assert current["truncated"] is True

    # Katta kirish ma’lumoti bir necha kutish oralig‘ida ham bir marta uzatiladi.
    communicate = subprocess.Popen.communicate
    calls = []

    def delayed_transfer(process, *args, **kwargs):
        import time

        calls.append(kwargs.get("timeout"))
        time.sleep(0.2)
        return communicate(process, *args, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "communicate", delayed_transfer)
    assert run_next()
    assert calls == [None]
    completed = owner.get(f"/api/jobs/{current['id']}/").json()
    assert completed["state"] == "COMPLETED", completed["error_code"]
    report = Report.objects.get(scan_id=completed["scan"]).document
    assert report["dataset_complete"] is False
    assert report["module_coverage"]["html"].startswith("PARTIAL")


def test_versioned_api_openapi_and_legacy_paths(clients):
    from django.test import Client

    owner, other = clients
    project = _project(owner, "API contract")
    target = _target(owner, project)
    assert _upload(owner, target).status_code == 201
    response = owner.get("/api/v1/findings/?page_size=1")
    assert response.json()["results"] == owner.get("/api/findings/?page_size=1").json()["results"]
    assert response["Cache-Control"] == "no-store"
    assert other.get(f"/api/v1/projects/{project}/").json()["error"]["status"] == 404
    assert owner.get("/api/v1/nonexistent/").json()["error"]["status"] == 404
    anonymous = Client(HTTP_HOST="127.0.0.1")
    assert anonymous.get("/api/v1/overview/").json()["error"]["status"] == 403
    secure = Client(HTTP_HOST="127.0.0.1", enforce_csrf_checks=True)
    secure.force_login(_active_account(owner))
    assert (
        secure.post("/api/v1/projects/", {"name": "Blocked"}, content_type="application/json").status_code
        == 403
    )
    schema = anonymous.get("/api/v1/openapi.json").json()
    assert schema["servers"] == [{"url": "/api/v1"}]
    assert "multipart/form-data" in schema["paths"]["/jobs/"]["post"]["requestBody"]["content"]
    assert schema["paths"]["/findings/{id}/"]["parameters"][0]["required"]
    import re

    from webscan.workspace.urls import api_patterns

    paths = {
        "/" + re.sub(r"<(?:int|str):([^>]+)>", r"{\1}", str(pattern.pattern)).replace("{pk}", "{id}")
        for pattern in api_patterns
    }
    assert paths == set(schema["paths"]) - {"/openapi.json"}


def test_deadline_notifications_and_risk_trend_are_project_scoped(clients):
    from webscan.workspace.models import FindingRecord

    owner, reviewer = clients
    member = _active_account(reviewer)
    project = _project(owner, "Remediation lifecycle")
    target = _target(owner, project)
    assert _upload(owner, target).status_code == 201
    finding = FindingRecord.objects.get(target_id=target).pk
    url = f"/api/v1/findings/{finding}/"
    assert _grant(owner, project, member, "REVIEWER").status_code == 201
    assert owner.patch(url, {"state": "ACCEPTED_RISK"}, content_type="application/json").status_code == 400
    past = (datetime.now(timezone.utc).date() - timedelta(days=2)).isoformat()
    response = owner.patch(
        url, {"assignee": member.pk, "remediation_due": past}, content_type="application/json"
    )
    assert response.status_code == 200, response.content
    assert reviewer.get("/api/v1/findings/?assignee=me&remediation=overdue").json()["count"] == 1
    notice = reviewer.get("/api/v1/notifications/?unread=true").json()["results"][0]
    assert notice["details"]["due_after"] == past
    notice_url = f"/api/v1/notifications/{notice['id']}/read/"
    assert owner.post(notice_url).status_code == 404
    read_at = reviewer.post(notice_url).json()["read_at"]
    assert read_at and reviewer.post(notice_url).json()["read_at"] == read_at
    assert reviewer.get("/api/v1/notifications/?unread=true").json()["count"] == 0
    trend = reviewer.get(f"/api/v1/portfolio/assets/{target}/?profile=risk-trend").json()["portfolio"][
        "risk_trend"
    ]
    assert trend[0]["distinct_findings"] == 1 and trend[0]["severity"] == {"MEDIUM": 1}
    assert (
        reviewer.patch(
            url,
            {"state": "ACCEPTED_RISK", "reviewer_note": "Approved deployment exception"},
            content_type="application/json",
        ).status_code
        == 200
    )
    assert owner.get("/api/v1/overview/").json()["overdue_findings"] == 0
    assert owner.delete(f"/api/v1/projects/{project}/members/{member.pk}/").status_code == 204
    assert reviewer.get("/api/v1/notifications/").json()["count"] == 0


def test_project_assessment_profiles_apply_only_to_their_jobs(clients):
    from django.core.files.uploadedfile import SimpleUploadedFile

    owner, other = clients
    project = _project(owner, "Profile settings")
    target = _target(owner, project)
    endpoint = f"/api/v1/projects/{project}/"
    values = {"assessment_profiles": {"extended": 11}}
    assert other.patch(endpoint, values, content_type="application/json").status_code == 404
    result = owner.patch(endpoint, values, content_type="application/json")
    assert result.status_code == 200, result.content
    assert result.json()["profiles"] == {"extended": 11}
    assert (
        owner.patch(
            endpoint, {"assessment_profiles": {"invalid": 31}}, content_type="application/json"
        ).status_code
        == 400
    )
    for profile, status in (("missing", 400), ("extended", 202)):
        result = owner.post(
            "/api/v1/jobs/",
            {
                "target": target,
                "module": "html",
                "profile": profile,
                "file": SimpleUploadedFile("fixture.html", b"<p>Fixture</p>"),
            },
        )
        assert result.status_code == status, result.content
    assert result.json()["timeout_seconds"] == 11
    assert owner.post(f"/api/v1/jobs/{result.json()['id']}/cancel/").status_code == 200


def test_multiprocess_worker_claims_each_job_once(clients, tmp_path):
    import subprocess
    import sys
    from collections import Counter

    from webscan.workspace.models import AssessmentJob, AuditEvent

    owner, _ = clients
    project = _project(owner, "Parallel workers")
    job_ids = []
    for number in range(12):
        target = _target(owner, project, f"https://example.test/parallel/{number}")
        response = _job_upload(owner, target)
        assert response.status_code == 202
        job_ids.append(response.json()["id"])

    worker_source = """
import sys
import time
from pathlib import Path
import django

django.setup()
from webscan.workspace import jobs

slot, directory = sys.argv[1:]
barrier = Path(directory)
real_execute = jobs._execute
first = True

def execute(job, should_stop):
    global first
    if first:
        first = False
        (barrier / slot).write_text(str(job.pk))
        expires = time.monotonic() + 10
        while not all((barrier / name).exists() for name in ("a", "b")):
            if time.monotonic() > expires:
                raise RuntimeError("Both workers did not claim overlapping jobs.")
            time.sleep(0.02)
    print(job.pk, flush=True)
    return real_execute(job, should_stop)

jobs._execute = execute
while jobs.run_next():
    pass
"""
    children = [
        subprocess.Popen(
            [sys.executable, "-c", worker_source, slot, str(tmp_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for slot in ("a", "b")
    ]
    executions = []
    try:
        for child in children:
            out, err = child.communicate(timeout=35)
            assert child.returncode == 0, err
            executions.extend(int(line) for line in out.splitlines())
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=5)
    assert (tmp_path / "a").read_text() != (tmp_path / "b").read_text()
    assert Counter(executions) == Counter(job_ids)
    assert AuditEvent.objects.filter(project_id=project, action="JOB_RUNNING").count() == len(job_ids)
    assert AuditEvent.objects.filter(project_id=project, action="JOB_COMPLETED").count() == len(job_ids)
    assert AssessmentJob.objects.filter(
        pk__in=job_ids, state="COMPLETED", declarations="", scan__isnull=False
    ).count() == len(job_ids)


def test_retention_preview_keeps_latest_scan_and_requires_project_owner(clients):
    from webscan.workspace.models import Scan

    owner, other = clients
    project = _project(owner, "Retention policy")
    target = _target(owner, project)
    now = datetime.now(timezone.utc)
    older = _upload(owner, target, _document(started=now - timedelta(days=200))).json()["id"]
    latest = _upload(owner, target, _document(started=now - timedelta(days=100))).json()["id"]
    Scan.objects.filter(pk=older).update(ingested_at=now - timedelta(days=200))
    Scan.objects.filter(pk=latest).update(ingested_at=now - timedelta(days=100))
    path = f"/api/v1/projects/{project}/retention-plan/"
    assert _grant(owner, project, _active_account(other), "ADMIN").status_code == 201
    assert other.get(path).status_code == 404
    assert owner.get(path + "?days=3651").status_code == 400
    plan = owner.get(path + "?days=90").json()
    assert plan["mode"] == "dry-run"
    assert plan["candidates"]["scans"] == plan["candidates"]["reports"] == 1
    assert plan["candidates"]["finding_occurrences"] == 1
    assert plan["protected"]["latest_scan_per_target_source"] == 1
    assert Scan.objects.filter(pk__in=[older, latest]).count() == 2


def test_crashed_worker_lease_is_recovered_without_a_duplicate_scan(clients, tmp_path):
    import subprocess
    import sys
    from time import monotonic, sleep

    from webscan.workspace.jobs import run_next
    from webscan.workspace.models import AssessmentJob, AuditEvent

    owner, _ = clients
    project = _project(owner, "Crash recovery")
    target = _target(owner, project)
    job_id = _job_upload(owner, target).json()["id"]
    ready = tmp_path / "claimed"
    script = """
import sys
import time
from pathlib import Path
import django

django.setup()
from webscan.workspace import jobs

def pause(job, should_stop):
    Path(sys.argv[1]).write_text(str(job.pk))
    time.sleep(20)
    raise RuntimeError("The crash fixture was not stopped.")

jobs._execute = pause
jobs.run_next()
"""
    child = subprocess.Popen([sys.executable, "-c", script, str(ready)])
    try:
        deadline = monotonic() + 8
        while not ready.exists() and child.poll() is None and monotonic() < deadline:
            sleep(0.02)
        assert ready.exists()
        assert ready.read_text() == str(job_id)
        assert owner.post(f"/api/v1/jobs/{job_id}/cancel/").json()["cancel_requested"]
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)

    assert not run_next()
    old = AssessmentJob.objects.get(pk=job_id)
    assert old.state == "RUNNING"
    AssessmentJob.objects.filter(pk=job_id).update(
        started_at=datetime.now(timezone.utc) - timedelta(seconds=91)
    )
    assert not run_next()
    old.refresh_from_db()
    assert (old.state, old.scan_id, old.declarations) == ("CANCELLED", None, "")
    assert AuditEvent.objects.filter(project_id=project, action="JOB_RUNNING").count() == 1


def test_concurrent_duplicate_submission_has_one_winner(clients):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from django.db import connection

    from webscan.workspace.jobs import enqueue, request_cancel
    from webscan.workspace.models import AssessmentJob, Target

    owner, _ = clients
    project = _project(owner, "Duplicate job race")
    target = Target.objects.get(pk=_target(owner, project))
    actor = _active_account(owner)
    gate = Barrier(2)

    def submit():
        try:
            gate.wait(timeout=5)
            return enqueue(target, actor, b"<p>Fixture</p>", 5).pk
        except ValueError as error:
            assert "already has" in str(error)
            return None
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(lambda _: submit(), range(2)))
    assert sum(job_id is not None for job_id in outcomes) == 1
    job = AssessmentJob.objects.get(target=target)
    request_cancel(job, actor)


def test_confirmed_retention_is_owner_only_atomic_and_preserves_protected_records(clients, monkeypatch):
    from webscan.workspace import retention
    from webscan.workspace.models import AuditEvent, FindingRecord, ReviewNotification, Scan

    owner_client, other_client = clients
    owner = _active_account(owner_client)
    other = _active_account(other_client)
    project = _project(owner_client, "Confirmed retention")
    foreign = _project(other_client, "Independent project")
    target = _target(owner_client, project)
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=200)
    scan_ids = [
        _upload(owner_client, target, _document(started=now - timedelta(days=age))).json()["id"]
        for age in (200, 100)
    ]
    Scan.objects.filter(pk=scan_ids[0]).update(ingested_at=old)
    Scan.objects.filter(pk=scan_ids[1]).update(ingested_at=old + timedelta(days=100))
    finding = FindingRecord.objects.get(target_id=target)
    events = [
        AuditEvent.objects.create(project_id=project, action="FIXTURE", object_type="project")
        for _ in range(2)
    ]
    unrelated = AuditEvent.objects.create(project_id=foreign, action="FIXTURE", object_type="project")
    AuditEvent.objects.filter(pk__in=[*(event.pk for event in events), unrelated.pk]).update(created_at=old)
    notice = ReviewNotification.objects.create(recipient=owner, finding=finding, event=events[0])
    plan = retention.preview(project, 90, confirmable=True)
    token = plan["confirmation"]

    with pytest.raises(ValueError, match="confirmation"):
        retention.apply(project, other, token)
    Scan.objects.filter(pk=scan_ids[0]).update(ingested_at=now)
    with pytest.raises(ValueError, match="candidates changed"):
        retention.apply(project, owner, token)
    Scan.objects.filter(pk=scan_ids[0]).update(ingested_at=old)

    def fail(*_args, **_kwargs):
        raise RuntimeError("fixture audit failure")

    with monkeypatch.context() as patch:
        patch.setattr(retention, "record", fail)
        with pytest.raises(RuntimeError, match="audit failure"):
            retention.apply(project, owner, token)
    assert Scan.objects.filter(pk=scan_ids[0]).exists()
    assert AuditEvent.objects.filter(pk=events[1].pk).exists()
    result = retention.apply(project, owner, token)
    assert result["deleted"]["scans"] == 1
    assert result["deleted"]["reports"] == 1
    assert result["deleted"]["finding_occurrences"] == 1
    assert not Scan.objects.filter(pk=scan_ids[0]).exists()
    assert Scan.objects.filter(pk=scan_ids[1]).exists()
    assert ReviewNotification.objects.filter(pk=notice.pk).exists()
    assert AuditEvent.objects.filter(pk__in=[unrelated.pk, events[0].pk]).count() == 2
    assert FindingRecord.objects.filter(pk=finding.pk).exists()
    audit = AuditEvent.objects.get(project_id=project, action="RETENTION_APPLIED")
    assert audit.actor_id == owner.pk and audit.details["deleted"]["scans"] == 1
    with pytest.raises(ValueError, match="candidates changed"):
        retention.apply(project, owner, token)


def test_retention_command_checks_password_and_requires_confirmation(clients, monkeypatch):
    from typer.testing import CliRunner

    from webscan.workspace import commands, retention
    from webscan.workspace.models import AuditEvent

    client, _ = clients
    project = _project(client, "Command retention")
    owner = _active_account(client)
    owner.set_password("disposable-fixture-passphrase")
    owner.save()
    event = AuditEvent.objects.create(project_id=project, action="FIXTURE", object_type="project")
    AuditEvent.objects.filter(pk=event.pk).update(created_at=datetime.now(timezone.utc) - timedelta(days=91))
    token = retention.preview(project, 90, confirmable=True)["confirmation"]
    runner = CliRunner()
    monkeypatch.setattr(commands, "_prepare", lambda *args: None)
    args = ["retention-apply", "--project", str(project)]
    assert runner.invoke(commands.workspace, args).exit_code == 2
    monkeypatch.setattr(commands.getpass, "getpass", lambda _: "wrong-fixture-password")
    assert runner.invoke(commands.workspace, [*args, "--confirm", token]).exit_code == 1
    assert AuditEvent.objects.filter(pk=event.pk).exists()
    monkeypatch.setattr(commands.getpass, "getpass", lambda _: "disposable-fixture-passphrase")
    applied = runner.invoke(commands.workspace, [*args, "--confirm", token])
    assert applied.exit_code == 0, applied.output
    assert not AuditEvent.objects.filter(pk=event.pk).exists()


def test_local_cli_import_permissions_and_dedup(clients, workspace_db, tmp_path, monkeypatch):
    from django.contrib.auth import get_user_model
    from typer.testing import CliRunner

    from webscan.cli import app
    from webscan.workspace import commands
    from webscan.workspace.models import Scan

    owner, other = clients
    project = _project(owner, "CLI import", ["https://example.test"])
    target = _target(owner, project)
    user = get_user_model().objects.get(pk=owner.session["_auth_user_id"])
    stranger = get_user_model().objects.get(pk=other.session["_auth_user_id"])
    for account in (user, stranger):
        account.set_password("local-fixture-password")
        account.save()
    monkeypatch.setattr(commands, "_prepare", lambda *_: None)
    monkeypatch.setattr(commands.getpass, "getpass", lambda *_: "local-fixture-password")
    report = tmp_path / "report.json"
    report.write_bytes(_document())
    args = [
        "workspace",
        "import-report",
        str(report),
        "--source",
        "webscan",
        "--target",
        str(target),
        "--db",
        str(workspace_db),
        "--username",
    ]
    runner = CliRunner()
    refused = runner.invoke(app, args + [stranger.username])
    assert refused.exit_code == 1, refused.output
    assert not Scan.objects.filter(target_id=target).exists()
    result = runner.invoke(app, args + [user.username])
    assert result.exit_code == 0, result.output
    assert "Imported scan" in result.output
    repeated = runner.invoke(app, args + [user.username])
    assert repeated.exit_code == 0 and "Existing scan" in repeated.output
    assert Scan.objects.filter(target_id=target).count() == 1


def test_native_cli_auto_import_authenticated_exact_target(clients, workspace_db, monkeypatch):
    import json
    from unittest.mock import patch

    from requests import Response
    from typer.testing import CliRunner

    from webscan.cli import app
    from webscan.workspace import commands
    from webscan.workspace.models import Scan

    owner, stranger = clients
    origin = "http://127.0.0.1:8765"
    url = origin + "/profile?token=PRIVATE-FIXTURE"
    project = _project(owner, "Native CLI", [origin])
    target = _target(owner, project, url=url)
    owner_user, stranger_user = _active_account(owner), _active_account(stranger)
    for account in (owner_user, stranger_user):
        account.set_password("fixture-password")
        account.save()
    monkeypatch.setattr(commands, "_prepare", lambda *_: None)
    monkeypatch.setattr(commands.getpass, "getpass", lambda *_: "fixture-password")
    args = ["--workspace-target", str(target), "--db", str(workspace_db), "--username"]
    runner = CliRunner()
    with patch("webscan.cli.HTTPClient") as client:
        mismatch = runner.invoke(app, ["scan", origin + "/other", *args, owner_user.username])
        assert mismatch.exit_code == 1 and "does not match" in mismatch.output
        denied = runner.invoke(app, ["scan", url, *args, stranger_user.username])
        assert denied.exit_code == 1
        client.assert_not_called()
        response = Response()
        response.url = url
        response.status_code = 200
        response._content = b"<html></html>"
        response.headers["Content-Type"] = "text/html"
        client.return_value.__enter__.return_value.get.return_value = response
        done = runner.invoke(
            app,
            [
                "scan",
                url,
                *args,
                owner_user.username,
                "-m",
                "headers",
                "--format",
                "json",
                "--min-severity",
                "critical",
            ],
        )
        assert done.exit_code == 0, done.output
        assert not json.loads(done.stdout)["findings"]
        client.return_value.__enter__.return_value.get.assert_called_once()
    saved = Scan.objects.get(target_id=target)
    assert saved.report.document["findings"]
    assert "PRIVATE-FIXTURE" not in str(saved.report.document)


def test_cli_import_rechecks_disabled_account(clients, workspace_db):
    from webscan.workspace import commands
    from webscan.workspace.models import Scan, Target

    owner, _ = clients
    target_id = _target(owner, _project(owner, "Disabled account"))
    target = Target.objects.get(pk=target_id)
    actor = _active_account(owner)
    actor.is_active = False
    actor.save()
    try:
        with pytest.raises(ValueError, match="account is unavailable"):
            commands.import_local_snapshot(target, actor, "webscan", _document())
    finally:
        actor.is_active = True
        actor.save()
    assert not Scan.objects.filter(target=target).exists()


def test_local_lab_live_permissions_and_persistence(clients, monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    from webscan.core.lab import LAB_WEB_PORTS
    from webscan.workspace import lab_views
    from webscan.workspace.models import Scan

    class LabHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "session=PRIVATE-LAB-VALUE")
            self.end_headers()
            self.wfile.write(b"<html><title>Lab</title></html>")

    server = None
    for port in LAB_WEB_PORTS:
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
            break
        except OSError:
            continue
    if server is None:
        if os.environ.get("WEBSCAN_REQUIRE_LOOPBACK"):
            pytest.fail("No fixed local laboratory port available.")
        pytest.skip("No local laboratory port available.")
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{port}"
    owner, stranger = clients
    project = _project(owner, "Live lab", [origin])
    target = _target(owner, project, origin)
    nested_target = _target(owner, project, origin + "/other")
    empty_project = _project(owner, "Unscoped")
    empty_target = _target(owner, empty_project, origin)
    endpoint = "/api/v1/lab-assessment/"

    def submit(client, ident, **values):
        return client.post(
            endpoint, {"target": ident, "confirm_local_lab": True, **values}, content_type="application/json"
        )

    try:
        lab_views.configure_lab_service(False, 8766)
        assert owner.get(endpoint).json()["enabled"] is False
        assert submit(owner, target).status_code == 403
        lab_views.configure_lab_service(True, 8766)
        assert owner.get(endpoint).json()["enabled"] is True
        assert submit(stranger, target).status_code == 404
        assert submit(owner, target, confirm_local_lab=False).status_code == 400
        assert submit(owner, target, url=origin).status_code == 400
        assert submit(owner, nested_target).status_code == 400
        assert submit(owner, empty_target).status_code == 400
        result = submit(owner, target)
        assert result.status_code == 201, result.content
        assert result.json()["errors"] == 0
        scan = Scan.objects.get(pk=result.json()["id"])
        assert scan.target_id == target
        assert scan.http_status == 200
        assert submit(owner, target).status_code == 503
        assert b"PRIVATE-LAB-VALUE" not in owner.get(f"/api/scans/{scan.pk}/").content
    finally:
        lab_views.configure_lab_service(False, 8766)
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_batch_import_partial_and_duplicate(clients, workspace_db, tmp_path, monkeypatch):
    import json

    from typer.testing import CliRunner

    from webscan.cli import app
    from webscan.workspace import commands
    from webscan.workspace.models import Scan

    owner, stranger = clients
    project = _project(owner, "Batch import", ["https://example.test"])
    target = _target(owner, project)
    user = _active_account(owner)
    other = _active_account(stranger)
    for account in (user, other):
        account.set_password("batch-fixture-password")
        account.save()
    monkeypatch.setattr(commands, "_prepare", lambda *_: None)
    monkeypatch.setattr(commands.getpass, "getpass", lambda *_: "batch-fixture-password")
    valid, invalid = tmp_path / "valid.json", tmp_path / "invalid.json"
    valid.write_bytes(_document())
    invalid.write_bytes(b"not json")
    args = [
        "workspace",
        "import-batch",
        str(valid),
        str(invalid),
        str(valid),
        "--source",
        "webscan",
        "--target",
        str(target),
        "--db",
        str(workspace_db),
        "--username",
    ]
    runner = CliRunner()
    assert runner.invoke(app, args + [other.username]).exit_code == 1
    assert not Scan.objects.filter(target_id=target).exists()
    result = runner.invoke(app, args + [user.username])
    assert result.exit_code == 1, result.output
    output = json.loads(result.output)
    assert [r["status"] for r in output["results"]] == ["IMPORTED", "FAILED", "EXISTING"]
    assert Scan.objects.filter(target_id=target).count() == 1


def test_dashboard_batch_and_dependencies(clients, tmp_path):
    from django.core.files.uploadedfile import SimpleUploadedFile

    from webscan.integrations.dependency_audit import load_pip_audit
    from webscan.reporting.scan_report import OutputFormat, render_report
    from webscan.workspace.models import Scan

    owner, stranger = clients
    origin = "https://example.test"
    project = _project(owner, "Dependency imports", [origin])
    target = _target(owner, project, origin)
    path = tmp_path / "dependencies.json"
    path.write_text(
        '{"dependencies":[{"name":"private-dependency","version":"1","vulns":[{"id":"TEST-1","fix_versions":[]}]}]}'
    )
    document = render_report(load_pip_audit(path, origin), OutputFormat.JSON).encode()
    endpoint = "/api/v1/reports/import-batch/"

    def payload():
        return {
            "target": target,
            "source": "webscan",
            "files": [
                SimpleUploadedFile("valid.json", document),
                SimpleUploadedFile("invalid.json", b"invalid"),
                SimpleUploadedFile("duplicate.json", document),
            ],
        }

    assert stranger.post(endpoint, payload()).status_code == 404
    result = owner.post(endpoint, payload())
    assert result.status_code == 200, result.content
    assert [row["status"] for row in result.json()["results"]] == ["IMPORTED", "FAILED", "EXISTING"]
    assert Scan.objects.filter(target_id=target).count() == 1
    pk = result.json()["results"][0]["id"]
    report = owner.get(f"/api/scans/{pk}/report/")
    assert b"DEP-002" in report.content
    assert b"private-dependency" not in report.content
    assert owner.get(f"/api/scans/{pk}/report/?format=terminal").status_code == 400


def test_browser_mode_permission_and_persistence(clients, monkeypatch):
    from webscan.core.models import ScanReport
    from webscan.workspace import lab_views

    owner, stranger = clients
    origin = "http://127.0.0.1:8765"
    project = _project(owner, "Browser lab", [origin])
    target = _target(owner, project, origin)
    calls = []

    def fixture(url):
        calls.append(url)
        return ScanReport(
            target=origin,
            final_url=None,
            http_status=None,
            started_at=datetime.now(timezone.utc).isoformat(),
            duration_seconds=None,
            modules=["html"],
            findings=[],
            errors=[],
            limitations=[],
            module_coverage={"html": "PARTIAL - fixture"},
            source="native:browser-lab",
            dataset_complete=False,
        )

    monkeypatch.setattr(lab_views, "assess_browser_lab", fixture)
    lab_views.configure_lab_service(True, 8766)
    payload = {"target": target, "confirm_local_lab": True, "mode": "browser"}
    endpoint = "/api/v1/lab-assessment/"
    try:
        assert stranger.post(endpoint, payload, content_type="application/json").status_code == 404
        assert calls == []
        response = owner.post(endpoint, payload, content_type="application/json")
        assert response.status_code == 201, response.content
        assert calls == [origin]
        report = owner.get(f"/api/scans/{response.json()['id']}/report/")
        assert report.json()["source"] == "native:browser-lab"
    finally:
        lab_views.configure_lab_service(False, 8766)


def test_manifest_mixed_sources_and_path_guard(clients, workspace_db, tmp_path, monkeypatch):
    import json

    from typer.testing import CliRunner

    from webscan.cli import app
    from webscan.workspace import commands

    owner, _ = clients
    project = _project(owner, "Mixed report manifest", ["https://example.test"])
    target = _target(owner, project)
    user = _active_account(owner)
    user.set_password("fixture-manifest-password")
    user.save()
    monkeypatch.setattr(commands, "_prepare", lambda *_: None)
    monkeypatch.setattr(commands.getpass, "getpass", lambda *_: "fixture-manifest-password")
    (tmp_path / "native.json").write_bytes(_document())
    (tmp_path / "whatweb.json").write_text(
        json.dumps([{"target": "https://example.test/", "plugins": {"PHP": {"version": ["8.0"]}}}])
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps([{"source": "webscan", "path": "../not-allowed.json"}]))
    args = [
        "workspace",
        "import-manifest",
        str(manifest),
        "--target",
        str(target),
        "--username",
        user.username,
        "--db",
        str(workspace_db),
    ]
    runner = CliRunner()
    assert runner.invoke(app, args).exit_code == 1
    manifest.write_text(
        json.dumps(
            [{"source": "webscan", "path": "native.json"}, {"source": "whatweb", "path": "whatweb.json"}]
        )
    )
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert [row["status"] for row in json.loads(result.output)["results"]] == ["IMPORTED", "IMPORTED"]


def test_multi_page_import_privacy_and_scope(clients, workspace_db):
    import json

    owner, other = clients
    base = "https://example.test"
    target = _target(owner, _project(owner, "Multi-page import", [base]), url=base)
    root = json.loads(_document())
    root.update(
        target=base,
        final_url=None,
        http_status=None,
        findings=[],
        errors=[],
        modules=[],
        module_coverage={},
        module_seconds={"DO-NOT-PERSIST": 1},
    )
    page = json.loads(_document())
    data = {
        "format": "webscan-pages-v1",
        "origin": root,
        "pages": [page],
        "unattempted": [],
        "statistics": {"duration_seconds": 1},
    }
    payload = json.dumps(data).encode()
    assert _upload(other, target, payload).status_code == 404
    result = _upload(owner, target, payload)
    assert result.status_code == 201, result.content
    scan = result.json()["id"]
    assert _upload(owner, target, payload).status_code == 200
    exported = owner.get(f"/api/scans/{scan}/report/").json()
    assert exported["findings"][0]["check_id"] == "HDR-003"
    assert "DO-NOT-PERSIST" not in str(exported)
    assert b"DO-NOT-PERSIST" not in workspace_db.read_bytes()
    assert other.get(f"/api/scans/{scan}/report/").status_code == 404
    page["findings"][0]["target"] = "https://outside.test/path"
    assert _upload(owner, target, json.dumps(data).encode()).status_code == 400
    assert owner.get(f"/api/scans/?target={target}").json()["count"] == 1


def test_repeat_import_rechecks_current_access(clients):
    from webscan.workspace.models import Target
    from webscan.workspace.services import import_snapshot

    owner, stranger = clients
    target = _target(owner, _project(owner, "Duplicate authorization"))
    content = _document()
    assert _upload(owner, target, content).status_code == 201
    asset = Target.objects.get(pk=target)
    with pytest.raises(ValueError, match="unavailable"):
        import_snapshot(asset, "webscan", content, actor=_active_account(stranger))
    actor = _active_account(owner)
    type(actor).objects.filter(pk=actor.pk).update(is_active=False)
    with pytest.raises(ValueError, match="unavailable"):
        import_snapshot(asset, "webscan", content, actor=actor)
