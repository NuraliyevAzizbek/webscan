
"""Automated passive ZAP assessment of the local HTTP lab."""

import json
import os
import signal
import subprocess

from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from webscan.core.lab import lab_origin
from webscan.integrations.zap_json import load_zap_report


ZAP_EXECUTABLE = Path(
    "/Applications/ZAP.app/Contents/Java/zap.sh"
)

LAB_ORIGIN = "http://127.0.0.1:8765"

MAX_REPORT_BYTES = 16 * 1024 * 1024


def build_plan(directory):
    return f"""
env:
  contexts:
    - name: WebScanLab
      urls:
        - "{LAB_ORIGIN}"
      includePaths:
        - 'http://127\\.0\\.0\\.1:8765/?$'

  parameters:
    failOnError: true
    failOnWarning: true

jobs:
  - type: passiveScan-config
    parameters:
      scanOnlyInScope: true

  - type: requestor
    requests:
      - url: "{LAB_ORIGIN}/"
        method: GET
        responseCode: 200

  - type: passiveScan-wait
    parameters:
      maxDuration: 2

  - type: report
    parameters:
      template: traditional-json
      reportDir: {json.dumps(str(directory))}
      reportFile: zap
      reportTitle: WebScan ZAP Laboratory
      displayReport: false
"""


def assess_zap_lab(origin, timeout=180):

    origin = lab_origin(origin)

    if origin != LAB_ORIGIN:
        raise ValueError(
            "ZAP requires the registered HTTP lab "
            "at http://127.0.0.1:8765."
        )

    if not 30 <= timeout <= 300:
        raise ValueError(
            "ZAP timeout must be between 30 and 300 seconds."
        )

    if not ZAP_EXECUTABLE.is_file():
        raise ValueError(
            "ZAP is unavailable. Install OWASP ZAP first."
        )

    started_at = datetime.now(timezone.utc).isoformat()
    started = monotonic()

    with TemporaryDirectory(prefix="webscan-zap-") as tmp:

        directory = Path(tmp)

        plan_path = directory / "plan.yaml"
        report_path = directory / "zap.json"
        zap_home = directory / "zap-home"

        zap_home.mkdir()

        plan_path.write_text(
            build_plan(directory),
            encoding="utf-8",
        )

        command = [
            str(ZAP_EXECUTABLE),
            "-dir",
            str(zap_home),
            "-host",
            "127.0.0.1",
            "-port",
            "8091",
            "-cmd",
            "-autorun",
            str(plan_path),
        ]

        try:
            with subprocess.Popen(
                command,
                cwd=directory,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            ) as process:

                try:
                    exit_code = process.wait(timeout=timeout)

                except subprocess.TimeoutExpired:
                    raise ValueError(
                        "ZAP laboratory deadline exhausted."
                    ) from None

                finally:
                    if process.poll() is None:
                        try:
                            os.killpg(
                                process.pid,
                                signal.SIGKILL,
                            )
                        except ProcessLookupError:
                            pass

                        process.wait()

        except OSError as error:
            raise ValueError(
                "Could not start the ZAP process."
            ) from error

        if exit_code != 0:
            raise ValueError(
                f"ZAP automation failed with exit code "
                f"{exit_code}. Check the laboratory, "
                "ZAP installation and local port 8091."
            )

        if not report_path.is_file():
            raise ValueError(
                "ZAP did not generate a JSON report."
            )

        if report_path.stat().st_size > MAX_REPORT_BYTES:
            raise ValueError(
                "ZAP report exceeds the supported size."
            )

        report = load_zap_report(report_path)

        if report.target != origin:
            raise ValueError(
                "ZAP report does not match the laboratory."
            )

        return replace(
            report,
            source="native:zap-lab",
            started_at=started_at,
            duration_seconds=monotonic() - started,
            modules=["ZAP passive assessment"],
            scope=[origin],
            dataset_complete=False,
            module_coverage={
                "zap": (
                    "PARTIAL - Local HTTP response "
                    "passive assessment"
                )
            },
            limitations=[
                "ZAP was executed automatically by WebScan.",
                "Findings were normalized from ZAP output "
                "and were not independently reproduced.",
                "Single-page passive assessment only.",
                "No crawling, active scan or exploit probes.",
                "Raw requests, responses and payloads "
                "are excluded.",
            ],
        )
