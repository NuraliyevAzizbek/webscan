
"""Automated Nikto header assessment of the local HTTP lab."""

import os
import shutil
import subprocess

from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from webscan.core.lab import lab_origin
from webscan.integrations.tool_reports import load_nikto_report


LAB_ORIGIN = "http://127.0.0.1:8765"

LAB_ENDPOINT = "127.0.0.1:8765"

MAX_REPORT_BYTES = 16 * 1024 * 1024


def assess_nikto_lab(origin, timeout=90):

    origin = lab_origin(origin)

    if origin != LAB_ORIGIN:
        raise ValueError(
            "Nikto requires the registered HTTP lab "
            "at http://127.0.0.1:8765."
        )

    if not 10 <= timeout <= 120:
        raise ValueError(
            "Nikto timeout must be between 10 and 120 seconds."
        )

    executable = shutil.which("nikto")

    if executable is None:
        raise ValueError(
            "Nikto is unavailable. Install Nikto first."
        )

    started_at = datetime.now(timezone.utc).isoformat()
    started = monotonic()

    with TemporaryDirectory(prefix="webscan-nikto-") as tmp:

        directory = Path(tmp)
        report_path = directory / "nikto.json"

        command = [
            executable,
            "-h",
            LAB_ORIGIN,
            "-Plugins",
            "headers;report_json",
            "-nointeractive",
            "-nolookup",
            "-nocheck",
            "-maxtime",
            f"{min(60, timeout - 5)}s",
            "-timeout",
            "5",
            "-Format",
            "json",
            "-output",
            str(report_path),
        ]

        env = {
            key: value
            for key, value in os.environ.items()
            if key.lower() not in {
                "http_proxy",
                "https_proxy",
                "all_proxy",
            }
        }

        env["NO_PROXY"] = "127.0.0.1"

        try:
            process = subprocess.run(
                command,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )

        except subprocess.TimeoutExpired:
            raise ValueError(
                "Nikto laboratory deadline exhausted."
            ) from None

        except OSError:
            raise ValueError(
                "Could not start the Nikto process."
            ) from None

        if process.returncode != 0:
            raise ValueError(
                f"Nikto failed with exit code "
                f"{process.returncode}."
            )

        if not report_path.is_file():
            raise ValueError(
                "Nikto did not generate a JSON report."
            )

        if report_path.stat().st_size > MAX_REPORT_BYTES:
            raise ValueError(
                "Nikto report exceeds the supported size."
            )

        report = load_nikto_report(report_path)

        if report.target != LAB_ENDPOINT:
            raise ValueError(
                "Nikto report does not match the laboratory."
            )

        if any(
            finding.target != LAB_ENDPOINT
            for finding in report.findings
        ):
            raise ValueError(
                "Unexpected target in Nikto report."
            )

        return replace(
            report,
            target=origin,
            source="native:nikto-lab",
            started_at=started_at,
            duration_seconds=monotonic() - started,
            modules=["Nikto header assessment"],
            scope=[origin],
            dataset_complete=False,
            findings=[
                replace(
                    finding,
                    description=(
                        "Reported by Nikto during "
                        "the local laboratory assessment."
                    ),
                )
                for finding in report.findings
            ],
            module_coverage={
                "nikto": (
                    "PARTIAL - Local HTTP header assessment"
                )
            },
            limitations=[
                "Nikto was executed automatically by WebScan.",
                "Results were normalized from Nikto output.",
                "Only the headers and JSON reporting plugins "
                "were enabled.",
                "Source records are informational because "
                "Nikto JSON does not provide per-item severity.",
                "Header applicability depends on HTTP context.",
                "Raw URLs and requests are excluded.",
            ],
        )
