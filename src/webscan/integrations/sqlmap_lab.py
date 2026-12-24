
"""SQLMap detection in the fixed local SQLite laboratory."""

import shutil
import subprocess

from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from webscan.core.lab import lab_origin
from webscan.integrations.tool_reports import load_sqlmap_report


LAB_ORIGIN = "http://127.0.0.1:8770"
LAB_TARGET = LAB_ORIGIN + "/product?id=1"

MAX_REPORT_BYTES = 16 * 1024 * 1024


def assess_sqlmap_lab(origin, timeout=120):

    origin = lab_origin(origin)

    if origin != LAB_ORIGIN:
        raise ValueError(
            "SQLMap requires the registered SQLite laboratory "
            "at http://127.0.0.1:8770."
        )

    if not 30 <= timeout <= 180:
        raise ValueError(
            "SQLMap timeout must be between 30 and 180 seconds."
        )

    executable = shutil.which("sqlmap")

    if executable is None:
        raise ValueError(
            "SQLMap is unavailable. Install SQLMap first."
        )

    started_at = datetime.now(timezone.utc).isoformat()
    started = monotonic()

    with TemporaryDirectory(prefix="webscan-sqlmap-") as tmp:

        directory = Path(tmp)

        targets_path = directory / "targets.txt"
        report_path = directory / "results.csv"
        output_path = directory / "output"

        targets_path.write_text(
            LAB_TARGET + "\n",
            encoding="utf-8",
        )

        command = [
            executable,
            "-m",
            str(targets_path),
            "--batch",
            "--level=1",
            "--risk=1",
            "--technique=B",
            "--ignore-proxy",
            "--ignore-redirects",
            "--timeout=5",
            "--retries=0",
            "--threads=1",
            "--answers=automatically bypass=N,"
            "exploit this SQL injection=N,"
            "extending=N,"
            "keep testing the others=N",
            f"--output-dir={output_path}",
            f"--results-file={report_path}",
        ]

        try:
            process = subprocess.run(
                command,
                cwd=directory,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )

        except subprocess.TimeoutExpired:
            raise ValueError(
                "SQLMap laboratory deadline exhausted."
            ) from None

        except OSError:
            raise ValueError(
                "Could not start the SQLMap process."
            ) from None

        if process.returncode != 0:
            raise ValueError(
                f"SQLMap failed with exit code "
                f"{process.returncode}."
            )

        if not report_path.is_file():
            raise ValueError(
                "SQLMap did not generate a CSV report."
            )

        if report_path.stat().st_size > MAX_REPORT_BYTES:
            raise ValueError(
                "SQLMap report exceeds the supported size."
            )

        report = load_sqlmap_report(report_path)

        if any(
            finding.target != origin
            for finding in report.findings
        ):
            raise ValueError(
                "Unexpected target in SQLMap report."
            )

        if report.findings:
            coverage = (
                "PARTIAL - Local SQLite detection evidence"
            )
        else:
            coverage = (
                "NOT_TESTED - No matching evidence returned"
            )

        return replace(
            report,
            target=origin,
            source="native:sqlmap-lab",
            started_at=started_at,
            duration_seconds=monotonic() - started,
            modules=["SQLMap laboratory assessment"],
            scope=[origin],
            dataset_complete=False,
            findings=[
                replace(
                    finding,
                    description=(
                        "Reported by SQLMap during "
                        "the local SQLite assessment."
                    ),
                    recommendation=(
                        "Use parameterized SQL queries "
                        "and validate request inputs."
                    ),
                )
                for finding in report.findings
            ],
            module_coverage={
                "sqlmap": coverage,
            },
            limitations=[
                "SQLMap was executed automatically by WebScan.",
                "Results were normalized from SQLMap CSV output.",
                "Restricted to the fixed local SQLite fixture.",
                "Exploitation and automatic WAF bypass declined.",
                "No database extraction operations requested.",
                "An empty report does not establish safety.",
            ],
        )
