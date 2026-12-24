
"""Automated WhatWeb technology inventory of the local lab."""

import os
import subprocess

from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from webscan.core.lab import lab_origin
from webscan.integrations.tool_reports import load_whatweb_report


LAB_ORIGIN = "http://127.0.0.1:8765"

WHATWEB_DIR = (
    Path.home() / "Desktop" / "webscan-tools" / "WhatWeb"
)

RUBY_BIN = Path("/opt/homebrew/opt/ruby/bin")

MAX_REPORT_BYTES = 16 * 1024 * 1024


def assess_whatweb_lab(origin, timeout=60):

    origin = lab_origin(origin)

    if origin != LAB_ORIGIN:
        raise ValueError(
            "WhatWeb requires the registered HTTP lab "
            "at http://127.0.0.1:8765."
        )

    if not 10 <= timeout <= 120:
        raise ValueError(
            "WhatWeb timeout must be between 10 and 120 seconds."
        )

    if not (WHATWEB_DIR / "whatweb").is_file():
        raise ValueError(
            "WhatWeb installation was not found."
        )

    bundle = RUBY_BIN / "bundle"

    if not bundle.is_file():
        raise ValueError(
            "Ruby Bundler was not found."
        )

    started_at = datetime.now(timezone.utc).isoformat()
    started = monotonic()

    with TemporaryDirectory(prefix="webscan-whatweb-") as tmp:

        directory = Path(tmp)
        report_path = directory / "whatweb.json"

        command = [
            str(bundle),
            "exec",
            "ruby",
            "./whatweb",
            LAB_ORIGIN + "/",
            "--aggression=1",
            "--follow-redirect=never",
            "--max-threads=1",
            "--open-timeout=5",
            "--read-timeout=5",
            f"--log-json={report_path}",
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

        env["PATH"] = (
            str(RUBY_BIN)
            + os.pathsep
            + env.get("PATH", "")
        )

        env["NO_PROXY"] = "127.0.0.1"

        try:
            process = subprocess.run(
                command,
                cwd=WHATWEB_DIR,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )

        except subprocess.TimeoutExpired:
            raise ValueError(
                "WhatWeb laboratory deadline exhausted."
            ) from None

        except OSError:
            raise ValueError(
                "Could not start the WhatWeb process."
            ) from None

        if process.returncode != 0:
            raise ValueError(
                f"WhatWeb failed with exit code "
                f"{process.returncode}."
            )

        if not report_path.is_file():
            raise ValueError(
                "WhatWeb did not generate a JSON report."
            )

        if report_path.stat().st_size > MAX_REPORT_BYTES:
            raise ValueError(
                "WhatWeb report exceeds the supported size."
            )

        report = load_whatweb_report(report_path)

        if report.target != origin:
            raise ValueError(
                "WhatWeb report does not match the laboratory."
            )

        if any(
            finding.target != origin
            for finding in report.findings
        ):
            raise ValueError(
                "Unexpected target in WhatWeb report."
            )

        coverage = (
            "PARTIAL - Local technology signatures"
            if report.findings
            else "NOT_TESTED - No recognized signatures"
        )

        return replace(
            report,
            target=origin,
            source="native:whatweb-lab",
            started_at=started_at,
            duration_seconds=monotonic() - started,
            modules=["WhatWeb technology inventory"],
            scope=[origin],
            dataset_complete=False,
            findings=[
                replace(
                    finding,
                    description=(
                        "Reported by WhatWeb during "
                        "the local laboratory assessment."
                    ),
                )
                for finding in report.findings
            ],
            module_coverage={
                "whatweb": coverage,
            },
            limitations=[
                "WhatWeb was executed automatically by WebScan.",
                "Results were normalized from WhatWeb output.",
                "Only aggression level 1 was enabled.",
                "Redirects were disabled.",
                "Technology signatures do not establish "
                "the presence of vulnerabilities.",
            ],
        )
