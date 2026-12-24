
"""Automated Nuclei configuration assessment of the local lab."""

import os
import shutil
import subprocess

from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from webscan.core.lab import lab_origin
from webscan.integrations.tool_reports import load_nuclei_report


LAB_ORIGIN = "http://127.0.0.1:8765"

TEMPLATE_ID = "webscan-lab-nosniff"

MAX_REPORT_BYTES = 16 * 1024 * 1024


TEMPLATE = r"""
id: webscan-lab-nosniff

info:
  name: Missing or invalid X-Content-Type-Options
  author: webscan
  severity: low
  description: Checks whether the HTTP response declares nosniff.
  remediation: Set X-Content-Type-Options to nosniff.
  tags: headers,misconfig

http:
  - method: GET
    path:
      - "{{BaseURL}}/"

    redirects: false

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200

      - type: regex
        part: header
        regex:
          - '(?mi)^x-content-type-options:[ \t]*nosniff[ \t]*\r?$'
        negative: true
"""


def assess_nuclei_lab(origin, timeout=60):

    origin = lab_origin(origin)

    if origin != LAB_ORIGIN:
        raise ValueError(
            "Nuclei requires the registered HTTP lab "
            "at http://127.0.0.1:8765."
        )

    if not 5 <= timeout <= 120:
        raise ValueError(
            "Nuclei timeout must be between 5 and 120 seconds."
        )

    executable = shutil.which("nuclei")

    if executable is None:
        raise ValueError(
            "Nuclei is unavailable. Install Nuclei first."
        )

    started_at = datetime.now(timezone.utc).isoformat()
    started = monotonic()

    with TemporaryDirectory(prefix="webscan-nuclei-") as tmp:

        directory = Path(tmp)

        template_path = directory / "template.yaml"
        report_path = directory / "nuclei.jsonl"

        template_path.write_text(
            TEMPLATE,
            encoding="utf-8",
        )

        report_path.touch(mode=0o600)

        command = [
            executable,
            "-u",
            LAB_ORIGIN,
            "-t",
            str(template_path),
            "-jsonl",
            "-no-interactsh",
            "-disable-update-check",
            "-disable-redirects",
            "-rate-limit",
            "1",
            "-o",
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
                cwd=directory,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )

        except subprocess.TimeoutExpired:
            raise ValueError(
                "Nuclei laboratory deadline exhausted."
            ) from None

        except OSError:
            raise ValueError(
                "Could not start the Nuclei process."
            ) from None

        if process.returncode != 0:
            raise ValueError(
                f"Nuclei failed with exit code "
                f"{process.returncode}."
            )

        if not report_path.is_file():
            raise ValueError(
                "Nuclei did not generate a report."
            )

        if report_path.stat().st_size > MAX_REPORT_BYTES:
            raise ValueError(
                "Nuclei report exceeds the supported size."
            )

        report = load_nuclei_report(report_path)

        if report.findings:

            if report.target != origin:
                raise ValueError(
                    "Nuclei report does not match the laboratory."
                )

            if any(
                finding.check_id != f"NUCLEI-{TEMPLATE_ID}"
                for finding in report.findings
            ):
                raise ValueError(
                    "Unexpected Nuclei template result."
                )

            coverage = "PARTIAL - Local HTTP header assessment"

        else:
            coverage = (
                "NOT_TESTED - No matching evidence returned"
            )

        return replace(
            report,
            target=origin,
            source="native:nuclei-lab",
            started_at=started_at,
            duration_seconds=monotonic() - started,
            modules=["Nuclei configuration assessment"],
            scope=[origin],
            dataset_complete=False,
            findings=[
                replace(
                    finding,
                    description=(
                        "Reported by Nuclei during "
                        "the local laboratory assessment."
                    ),
                    recommendation=(
                        "Set X-Content-Type-Options to nosniff."
                    ),
                )
                for finding in report.findings
            ],
            module_coverage={
                "nuclei": coverage,
            },
            limitations=[
                "Nuclei was executed automatically by WebScan.",
                "Results were normalized from Nuclei output.",
                "Only the embedded HTTP header template was used.",
                "An empty report does not establish successful coverage.",
                "Raw requests, responses and payloads are excluded.",
            ],
        )
