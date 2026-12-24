"""Inventory the explicit loopback ports used by the WebScan teaching lab.

This is deliberately not a general remote scanner. No hostnames, networks,
arbitrary Nmap arguments or elevated privileges are accepted.
"""

import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from webscan.core.models import Finding
from webscan.integrations.nmap_xml import MAX_REPORT_BYTES, NmapReportError, _parse_xml, load_nmap_report

LAB_HOST = "127.0.0.1"
LAB_PORTS = (8443, 8444, 8765, 8766, 8767, 8768, 8769, 8770)


def inventory_lab(ports: list[int] | None = None, *, timeout: int = 45) -> tuple[bytes, list[Finding]]:
    """Run a real Nmap TCP inventory of specifically allowed local lab ports."""
    selected = sorted(set(ports if ports else LAB_PORTS))
    if not selected or any(port not in LAB_PORTS for port in selected):
        raise ValueError("Choose only the documented local laboratory ports.")
    if not 5 <= timeout <= 120:
        raise ValueError("Choose a timeout between 5 and 120 seconds.")
    executable = shutil.which("nmap")
    if executable is None:
        raise ValueError("Nmap is not installed or is unavailable on PATH.")
    with TemporaryDirectory(prefix="webscan-nmap-lab-") as directory:
        path = Path(directory) / "inventory.xml"
        # TCP connect only, no DNS, scripts, service probes, arbitrary targets or privileges.
        # Service labels in Nmap's port table are not verified service identities.
        command = [
            executable, "-sT", "-n", "-Pn", "-p", ",".join(map(str, selected)),
            "--host-timeout", f"{timeout}s", "-oX", str(path), LAB_HOST,
        ]
        try:
            completed = subprocess.run(
                command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=timeout + 2, check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise ValueError("Nmap laboratory inventory timed out.") from error
        except OSError as error:
            raise ValueError("Could not start Nmap.") from error
        if completed.returncode != 0:
            raise ValueError(f"Nmap failed (exit code {completed.returncode}).")
        try:
            findings = load_nmap_report(path)
            with path.open("rb") as stream:
                content = stream.read(MAX_REPORT_BYTES + 1)
        except (NmapReportError, OSError) as error:
            raise ValueError("Nmap did not produce a valid completed XML inventory.") from error
        if len(content) > MAX_REPORT_BYTES:
            raise ValueError("Nmap inventory exceeds the XML size limit.")
        expected = {"NMAP-HOST", *(f"NMAP-TCP-{port}" for port in selected)}
        if (
            not any(item.check_id == "NMAP-HOST" for item in findings)
            or any(item.target != LAB_HOST or item.check_id not in expected for item in findings)
        ):
            raise ValueError("Nmap inventory did not match the local laboratory scope.")
        root = _parse_xml(content)
        hosts = root.findall("host")
        if len(hosts) != 1 or hosts[0].get("timedout") == "true":
            raise ValueError("Nmap did not finish the laboratory inventory.")
        host = hosts[0]
        status = host.find("status")
        entries = host.findall("ports/port")
        port_ids = [entry.get("portid") for entry in entries]
        if (
            status is None or status.get("state") != "up"
            or len(port_ids) != len(set(port_ids))
            or any(entry.get("protocol") != "tcp" or entry.get("portid") not in
                   {str(port) for port in selected} for entry in entries)
        ):
            raise ValueError("Nmap did not finish the laboratory inventory.")
        try:
            omitted = sum(int(entry.get("count", "")) for entry in host.findall("ports/extraports"))
        except ValueError as error:
            raise ValueError("Nmap provided invalid port totals.") from error
        if omitted < 0 or len(entries) + omitted != len(selected):
            raise ValueError("Nmap did not account for all selected laboratory ports.")
        return content, findings
