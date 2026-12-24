
"""Unified execution engine for registered local laboratories."""

import json
import os
import subprocess
import sys

from datetime import datetime, timezone
from pathlib import Path
from tempfile import mkdtemp
from time import monotonic


HTTP_LAB = "http://127.0.0.1:8765"
HTTPS_LAB = "https://127.0.0.1:8443"
SQL_LAB = "http://127.0.0.1:8770"

MAX_REPORT_BYTES = 16 * 1024 * 1024


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def save_manifest(path, manifest):
    temporary = path.with_suffix(".tmp")

    temporary.write_text(
        json.dumps(
            manifest,
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    temporary.replace(path)


def execute_command(executable, arguments, log, timeout):

    process = subprocess.run(
        [str(executable), *arguments],
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        check=False,
    )

    if process.returncode != 0:
        raise ValueError(
            f"Command failed with exit code "
            f"{process.returncode}."
        )


def run_unified_lab(
    *,
    confirm_advisory_query=False,
    on_progress=print,
):

    if not confirm_advisory_query:
        raise ValueError(
            "Confirm the external dependency advisory query."
        )

    executable = Path(sys.executable).parent / "webscan"

    if not executable.is_file():
        raise ValueError(
            "WebScan executable was not found "
            "in the current Python environment."
        )

    base_dir = Path("reports/final").resolve()
    base_dir.mkdir(parents=True, exist_ok=True)

    run_dir = Path(
        mkdtemp(
            prefix="unified-",
            dir=base_dir,
        )
    )

    os.chmod(run_dir, 0o700)

    manifest_path = run_dir / "manifest.json"

    started = monotonic()

    manifest = {
        "engine": "webscan-unified-lab",
        "status": "RUNNING",
        "started_at": utc_now(),
        "finished_at": None,
        "duration_seconds": None,
        "scope": [
            HTTP_LAB,
            HTTPS_LAB,
            SQL_LAB,
        ],
        "results": [],
    }

    steps = [
        (
            "nmap",
            [
                "nmap-lab",
                "--confirm-local-lab",
                "--port", "8765",
                "-o", str(run_dir / "nmap.xml"),
            ],
            120,
        ),
        (
            "sslyze",
            [
                "tls-lab",
                HTTPS_LAB,
                "--confirm-local-lab",
                "--timeout", "90",
            ],
            120,
        ),
        (
            "playwright",
            [
                "browser-lab",
                HTTP_LAB,
                "--confirm-local-lab",
                "--timeout", "30",
            ],
            90,
        ),
        (
            "zap",
            [
                "zap-lab",
                HTTP_LAB,
                "--confirm-local-lab",
                "--timeout", "180",
            ],
            210,
        ),
        (
            "nuclei",
            [
                "nuclei-lab",
                HTTP_LAB,
                "--confirm-local-lab",
                "--timeout", "60",
            ],
            90,
        ),
        (
            "nikto",
            [
                "nikto-lab",
                HTTP_LAB,
                "--confirm-local-lab",
                "--timeout", "90",
            ],
            120,
        ),
        (
            "sqlmap",
            [
                "sqlmap-lab",
                SQL_LAB,
                "--confirm-local-lab",
                "--timeout", "120",
            ],
            150,
        ),
        (
            "whatweb",
            [
                "whatweb-lab",
                HTTP_LAB,
                "--confirm-local-lab",
                "--timeout", "60",
            ],
            90,
        ),
        (
            "dependencies",
            [
                "dependencies",
                "--origin", HTTP_LAB,
                "--audit-env",
                "--confirm-advisory-query",
            ],
            300,
        ),
    ]

    save_manifest(manifest_path, manifest)

    for index, (name, arguments, timeout) in enumerate(
        steps,
        start=1,
    ):

        step_started = monotonic()

        report_path = run_dir / f"{name}.json"
        log_path = run_dir / f"{name}.log"

        result = {
            "module": name,
            "status": "RUNNING",
            "started_at": utc_now(),
            "duration_seconds": None,
            "report": None,
            "log": log_path.name,
            "source": None,
            "result_count": None,
            "coverage": None,
            "error": None,
        }

        manifest["results"].append(result)
        save_manifest(manifest_path, manifest)

        on_progress(
            f"[{index}/{len(steps)}] {name}: running..."
        )

        try:
            with log_path.open("wb") as log:

                if name == "nmap":

                    execute_command(
                        executable,
                        arguments,
                        log,
                        timeout,
                    )

                    execute_command(
                        executable,
                        [
                            "report",
                            str(run_dir / "nmap.xml"),
                            "--source-format", "nmap",
                            "--format", "json",
                            "-o", str(report_path),
                        ],
                        log,
                        60,
                    )

                else:

                    execute_command(
                        executable,
                        [
                            *arguments,
                            "--format", "json",
                            "-o", str(report_path),
                        ],
                        log,
                        timeout,
                    )

            if not report_path.is_file():
                raise ValueError(
                    "Report was not generated."
                )

            if report_path.stat().st_size > MAX_REPORT_BYTES:
                raise ValueError(
                    "Report exceeds the supported size."
                )

            payload = json.loads(
                report_path.read_text(
                    encoding="utf-8",
                )
            )

            if not isinstance(payload, dict):
                raise ValueError(
                    "Invalid report structure."
                )

            findings = payload.get("findings")

            if not isinstance(findings, list):
                raise ValueError(
                    "Invalid report findings."
                )

            result["report"] = report_path.name
            result["source"] = payload.get("source")
            result["result_count"] = len(findings)
            result["coverage"] = payload.get(
                "module_coverage"
            )

            if payload.get("errors"):
                result["status"] = "REPORT_WITH_ERRORS"
            else:
                result["status"] = "REPORT_CREATED"

        except subprocess.TimeoutExpired:

            result["status"] = "TIMEOUT"
            result["error"] = "Execution deadline exhausted."

        except (ValueError, OSError) as error:

            result["status"] = "FAILED"
            result["error"] = str(error)

        result["duration_seconds"] = round(
            monotonic() - step_started,
            3,
        )

        save_manifest(manifest_path, manifest)

        on_progress(
            f"[{index}/{len(steps)}] {name}: "
            f"{result['status']} "
            f"({result['duration_seconds']} s)"
        )

    completed = sum(
        result["status"] == "REPORT_CREATED"
        for result in manifest["results"]
    )

    manifest["summary"] = {
        "total": len(steps),
        "completed": completed,
        "failed": len(steps) - completed,
    }

    manifest["status"] = (
        "REPORTS_CREATED"
        if completed == len(steps)
        else "PARTIAL"
    )

    manifest["finished_at"] = utc_now()

    manifest["duration_seconds"] = round(
        monotonic() - started,
        3,
    )

    save_manifest(manifest_path, manifest)

    return manifest_path, manifest
