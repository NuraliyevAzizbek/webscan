"""Optional SSLyze protocol/certificate inventory for the fixed owned HTTPS lab."""

import json
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.parse import urlsplit

from webscan.core.lab import lab_origin
from webscan.integrations.tool_reports import MAX_BYTES, load_sslyze_report
from webscan.utils.report_input import unique_report_fields
from dataclasses import replace


def inventory_tls_lab(origin, timeout=90):
    origin = lab_origin(origin)
    parsed = urlsplit(origin)
    if parsed.scheme != "https":
        raise ValueError("TLS lab inventory requires an HTTPS laboratory origin.")
    if not 5 <= timeout <= 120:
        raise ValueError("TLS laboratory timeout must be between 5 and 120 seconds.")
    if find_spec("sslyze") is None:
        raise ValueError("Install the optional webscan[tls-lab] dependencies.")
    endpoint = f"127.0.0.1:{parsed.port}"
    with TemporaryDirectory(prefix="webscan-tls-lab-") as tmp:
        output = Path(tmp) / "inventory.json"
        # Explicit TLS handshake-only options; no arbitrary SSLyze arguments.
        command = [
            sys.executable,
            "-m",
            "sslyze",
            "--quiet",
            "--slow_connection",
            "--sslv2",
            "--sslv3",
            "--tlsv1",
            "--tlsv1_1",
            "--tlsv1_2",
            "--tlsv1_3",
            "--certinfo",
            "--json_out",
            str(output),
            endpoint,
        ]
        try:
            with subprocess.Popen(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                cwd=tmp,
            ) as child:
                deadline = monotonic() + timeout
                try:
                    while child.poll() is None:
                        if monotonic() >= deadline or (output.exists() and output.stat().st_size > MAX_BYTES):
                            raise ValueError("SSLyze exceeded the laboratory time or output limit.")
                        sleep(0.1)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
            if not output.is_file():
                raise ValueError("SSLyze did not produce a laboratory report.")
            with output.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("SSLyze output exceeds 16 MiB.")
            payload = json.loads(raw, object_pairs_hook=unique_report_fields)
            hosts = payload.get("server_scan_results")
            if not isinstance(hosts, list) or len(hosts) != 1:
                raise ValueError("Expected a single laboratory inventory.")
            location = hosts[0].get("server_location", {})
            if location.get("hostname") != "127.0.0.1" or location.get("port") != parsed.port:
                raise ValueError("SSLyze reported a destination outside the laboratory.")
            report = load_sslyze_report(output)

            report = replace(
                report,
                source="native:sslyze-lab",
                modules=["SSLyze local lab inventory"],
                limitations=[
                    "SSLyze was executed by WebScan against the "
                    "confirmed local HTTPS laboratory.",
                    "Results are normalized from SSLyze output "
                    "and were not independently reproduced.",
                    *report.limitations[1:],
                ],
                findings=[
                    replace(
                        finding,
                        description="Reported by SSLyze during "
                                    "the local laboratory assessment.",
                    )
                    for finding in report.findings
                ],
            )

            return raw, report
        except (OSError, TypeError, AttributeError, UnicodeError, RecursionError) as error:
            raise ValueError("SSLyze could not produce a valid laboratory inventory.") from error
