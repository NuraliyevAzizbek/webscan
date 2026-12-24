"""Optional Chromium smoke and local API timing against the installed wheel."""

import json
import os
import secrets
import socket
import sys
from pathlib import Path
from shutil import which
from subprocess import Popen, TimeoutExpired, run
from tempfile import mkdtemp
from time import monotonic, sleep

import requests

stage = Path.cwd()
scratch = Path(mkdtemp(prefix="webscan-browser-fixture-"))
chrome_path = os.environ.get("WEBSCAN_CHROME") or which("chromium") or which("google-chrome")
if not chrome_path and sys.platform == "darwin":
    chrome_path = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
if not chrome_path or not Path(chrome_path).is_file():
    raise SystemExit("Set WEBSCAN_CHROME to the path of the Chromium executable.")
node = os.environ.get("WEBSCAN_NODE") or which("node")
if not node:
    raise SystemExit("Set WEBSCAN_NODE to Node.js 22 or newer.")
capture = scratch / "fixture.html"
capture.write_text('<script src="http://example.test/static.js"></script>', encoding="utf-8")
fixture_count = 2000
database = scratch / "workspace.sqlite3"
cli = Path(sys.executable).parent / ("webscan.exe" if os.name == "nt" else "webscan")
run([str(cli), "workspace", "init", "--db", str(database)], check=True, capture_output=True, timeout=30)
user = "browser-qa-fixture"
password = "fixture-" + secrets.token_urlsafe(18)
key = database.with_suffix(".sqlite3.key").read_text().strip()
child_env = {
    **os.environ,
    "DJANGO_SETTINGS_MODULE": "webscan.workspace.settings",
    "WEBSCAN_WORKSPACE_DB": str(database),
    "WEBSCAN_WORKSPACE_KEY": key,
    "WEBSCAN_FIXTURE_USERNAME": user,
    "WEBSCAN_FIXTURE_PASSWORD": password,
}
run(
    [
        sys.executable,
        "-c",
        "import django, os; django.setup(); from django.contrib.auth import get_user_model; get_user_model().objects.create_user(username=os.environ['WEBSCAN_FIXTURE_USERNAME'], password=os.environ['WEBSCAN_FIXTURE_PASSWORD'])",
    ],
    check=True,
    env=child_env,
    timeout=20,
)
with socket.socket() as socket_for_port:
    socket_for_port.bind(("127.0.0.1", 0))
    port = socket_for_port.getsockname()[1]
base = f"http://127.0.0.1:{port}"
server = Popen(
    [str(cli), "workspace", "serve", "--port", str(port), "--db", str(database)],
    stdout=open(scratch / "server.log", "w"),
    stderr=open(scratch / "server.err", "w"),
)
chrome = None


def until(test):
    deadline = monotonic() + 15
    while monotonic() < deadline:
        try:
            result = test()
            if result:
                return result
        except (requests.RequestException, FileNotFoundError):
            pass
        sleep(0.15)
    raise RuntimeError("The local smoke stage did not start in time.")


try:
    with requests.Session() as session:
        session.trust_env = False
        until(lambda: session.get(base + "/api/health/", timeout=1).ok)

        def write(path, **kwargs):
            return session.post(
                base + path,
                headers={
                    "X-CSRFToken": session.cookies.get("webscan_workspace_csrf", ""),
                    "Origin": base,
                },
                timeout=10,
                **kwargs,
            )

        session.get(base + "/login/", timeout=3).raise_for_status()
        login = write(
            "/login/",
            data={
                "username": user,
                "password": password,
                "csrfmiddlewaretoken": session.cookies["webscan_workspace_csrf"],
            },
            allow_redirects=False,
        )
        assert login.status_code == 302 and "webscan_workspace_session" in session.cookies
        project = write(
            "/api/projects/", json={"name": "Browser QA fixture", "allowed_origins": ["https://example.test"]}
        )
        project.raise_for_status()
        target = write(
            "/api/targets/",
            json={
                "project": project.json()["id"],
                "label": "Fixture profile",
                "url": "https://example.test/profile",
            },
        )
        target.raise_for_status()
        report = {
            "schema_version": 1,
            "target": "https://example.test/profile",
            "final_url": "https://example.test/profile",
            "http_status": 200,
            "started_at": "2026-01-01T00:00:00+00:00",
            "duration_seconds": 0.2,
            "modules": ["headers"],
            "errors": [],
            "limitations": [],
            "dataset_complete": True,
            "module_coverage": {"headers": "COMPLETED - Completed"},
            "findings": [
                {
                    "module": "Headers",
                    "target": "https://example.test/profile",
                    "check_id": "HDR-003",
                    "title": "Test-only fixture",
                    "status": "WARNING",
                    "severity": "MEDIUM",
                    "confidence": "HIGH",
                    "description": "Test fixture",
                    "evidence": "Fixture only",
                    "recommendation": "Fixture only",
                    "scanner_key": "headers",
                    "subject": f"qa-fixture-{index}",
                }
                for index in range(fixture_count)
            ],
        }
        started = monotonic()
        result = write(
            "/api/reports/import/",
            data={"target": target.json()["id"], "source": "webscan"},
            files={"file": ("fixture.json", json.dumps(report).encode(), "application/json")},
        )
        result.raise_for_status()
        print(
            f"Local API imported {fixture_count} fixture findings in {monotonic() - started:.3f} seconds.",
            flush=True,
        )
        started = monotonic()
        listing = session.get(base + "/api/findings/?page=20&page_size=100&sort=severity", timeout=3)
        listing.raise_for_status()
        assert listing.json()["count"] == fixture_count and len(listing.json()["results"]) == 100
        page_time = monotonic() - started
        started = monotonic()
        html = session.get(base + f"/api/scans/{result.json()['id']}/report/?format=html", timeout=10)
        html.raise_for_status()
        print(
            f"Page 20 of 100 rows: {page_time:.3f}s. HTML report: {monotonic() - started:.3f}s, {len(html.content)} bytes.",
            flush=True,
        )
        overview = session.get(base + "/api/overview/", timeout=3)
        print(
            "Fixture API counts:",
            [overview.json().get(key) for key in ("projects", "targets", "scans", "open_findings")],
            flush=True,
        )
    profile = scratch / "chrome-profile"
    chrome = Popen(
        [
            chrome_path,
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--proxy-server=direct://",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            "--remote-debugging-port=0",
            "--remote-debugging-address=127.0.0.1",
            f"--user-data-dir={profile}",
            "about:blank",
        ],
        stdout=open(scratch / "chrome.log", "w"),
        stderr=open(scratch / "chrome.err", "w"),
    )
    devtools = until(lambda: (profile / "DevToolsActivePort").read_text().splitlines())
    configuration = {
        "devtools": int(devtools[0]),
        "base": base,
        "user": user,
        "password": password,
        "screenshot": str(stage / "dashboard-smoke.png"),
        "capture": str(capture),
        "count": fixture_count,
    }
    run(
        [node, str(Path(__file__).with_suffix(".mjs"))],
        env={**os.environ, "WEBSCAN_SMOKE": json.dumps(configuration)},
        check=True,
        timeout=45,
    )
finally:
    for process in (chrome, server):
        if process is None or process.poll() is not None:
            continue
        process.terminate()
        try:
            process.wait(timeout=10)
        except TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
