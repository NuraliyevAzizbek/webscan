import logging
from ipaddress import ip_address
from pathlib import Path
from xml.etree.ElementTree import Element, TreeBuilder
from xml.parsers import expat

from webscan.core.models import Confidence, Finding, ScanReport, Severity, Status


logger = logging.getLogger(__name__)
MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_XML_ELEMENTS = 150_000
MAX_XML_DEPTH = 64
MAX_OBSERVATIONS = 50_000
REFERENCE = "https://nmap.org/book/output-formats-xml-output.html"


class NmapReportError(ValueError):
    """An Nmap XML file could not be imported."""


def load_nmap_scan_report(path: Path) -> ScanReport:
    """Wrap the existing inventory in the shared export model."""
    findings = load_nmap_report(path)
    return ScanReport(
        target=", ".join(dict.fromkeys(item.target for item in findings)) or "Unavailable",
        final_url=None, http_status=None, started_at="Unavailable", duration_seconds=None,
        modules=["Nmap XML import"], findings=findings, errors=[],
        limitations=["Only detailed host state and open port records were imported. WebScan did not verify the inventory."],
        source="imported:nmap",
        module_coverage={"nmap": "IMPORTED - Inventory records only"},
    )


def load_nmap_report(path: Path) -> list[Finding]:
    """Import host and port observations from a completed Nmap XML report."""
    try:
        if not path.is_file():
            raise NmapReportError("Report must be a regular file.")
        with path.open("rb") as source:
            content = source.read(MAX_REPORT_BYTES + 1)
    except OSError as error:
        raise NmapReportError("Could not read the report file.") from error

    if len(content) > MAX_REPORT_BYTES:
        raise NmapReportError(f"Report exceeds {MAX_REPORT_BYTES // (1024 * 1024)} MiB.")

    root = _parse_xml(content)
    if root.tag != "nmaprun" or root.get("scanner") != "nmap":
        raise NmapReportError("Expected an Nmap XML report.")

    finished = root.find("runstats/finished")
    if finished is None:
        raise NmapReportError("Report has no completed run statistics.")
    if finished.get("exit") not in {None, "success"}:
        raise NmapReportError("Nmap reported an unsuccessful scan.")

    findings = []
    for host in root.findall("host"):
        findings.extend(_host_findings(host))
        if len(findings) > MAX_OBSERVATIONS:
            raise NmapReportError("Nmap report exceeds the observation limit.")

    logger.debug("Imported %d observations from Nmap XML", len(findings))
    return findings


def _parse_xml(content: bytes) -> Element:
    builder = TreeBuilder()
    parser = expat.ParserCreate(namespace_separator="}")
    depth = 0
    elements = 0

    def start(name: str, attributes: dict[str, str]) -> None:
        nonlocal depth, elements
        depth += 1
        elements += 1
        if depth > MAX_XML_DEPTH or elements > MAX_XML_ELEMENTS:
            raise NmapReportError("Nmap report exceeds the XML structure limit.")
        builder.start(name, attributes)

    def end(name: str) -> None:
        nonlocal depth
        builder.end(name)
        depth -= 1

    parser.StartElementHandler = start
    parser.EndElementHandler = end

    def check_doctype(
        name: str, system_id: str | None, public_id: str | None, has_subset: int
    ) -> None:
        if name != "nmaprun" or system_id is not None or public_id is not None or has_subset:
            raise NmapReportError("Custom XML document type declarations are unsupported.")

    parser.StartDoctypeDeclHandler = check_doctype
    try:
        parser.Parse(content, True)
    except (expat.ExpatError, LookupError) as error:
        raise NmapReportError("Invalid Nmap XML.") from error
    return builder.close()


def _host_findings(host: Element) -> list[Finding]:
    status = host.find("status")
    if status is None or not status.get("state"):
        raise NmapReportError("Host entry has no state.")

    for entry in host.findall("address"):
        address_type = entry.get("addrtype", "ipv4")
        if address_type in {"ipv4", "ipv6"}:
            try:
                address = ip_address(entry.get("addr", ""))
            except ValueError as error:
                raise NmapReportError("Host entry has an invalid IP address.") from error
            if address_type != f"ipv{address.version}":
                raise NmapReportError("Host address does not match its IP version.")
            target = str(address)
            if not target.isprintable():
                raise NmapReportError("Host entry has an invalid IP address.")
            break
    else:
        raise NmapReportError("Host entry has no IP address.")

    evidence = f"State: {_display_value(status, 'state')}"
    if reason := _display_value(status, "reason"):
        evidence += f" | Reason: {reason}"
    findings = [_observation(target, "NMAP-HOST", "Host state", evidence)]

    for port in host.findall("ports/port"):
        if port.get("protocol") == "ip":
            continue
        state = port.find("state")
        if state is None or not state.get("state"):
            raise NmapReportError("Port entry has no state.")
        if state.get("state") == "open":
            findings.append(_open_port(target, port, state))

    return findings


def _open_port(target: str, port: Element, state: Element) -> Finding:
    protocol = port.get("protocol")
    port_id = port.get("portid", "")
    if (
        protocol not in {"tcp", "udp", "sctp"}
        or not port_id.isascii()
        or not port_id.isdecimal()
        or len(port_id) > 5
        or int(port_id) > 65535
    ):
        raise NmapReportError("Open port entry has an invalid port or protocol.")

    port_number = int(port_id)
    details = [f"Port: {port_number}/{protocol}", "State: open"]
    if reason := _display_value(state, "reason"):
        details.append(f"Reason: {reason}")
    service = port.find("service")
    confidence = Confidence.HIGH
    if service is not None:
        for attribute, label in (
            ("name", "Service"), ("product", "Product"), ("version", "Version"),
            ("extrainfo", "Details"), ("tunnel", "Tunnel"),
            ("method", "Identification method"), ("conf", "Service confidence"),
        ):
            if value := _display_value(service, attribute):
                details.append(f"{label}: {value}")

        if service.get("method") != "probed":
            confidence = Confidence.LOW
        elif service.get("conf") not in {"8", "9", "10"}:
            confidence = Confidence.MEDIUM

    return _observation(
        target, f"NMAP-{protocol.upper()}-{port_number}", "Open port", " | ".join(details),
        "Verify that the service and its network exposure are required.",
        confidence,
    )


def _display_value(element: Element, attribute: str) -> str:
    value = element.get(attribute, "")[:256]
    return "".join(char if char.isprintable() else " " for char in value).strip()


def _observation(
    target: str,
    check_id: str,
    title: str,
    evidence: str,
    recommendation: str = "",
    confidence: Confidence = Confidence.HIGH,
) -> Finding:
    return Finding(
        module="Nmap Inventory", scanner_key="imported:nmap",
        title=title,
        severity=Severity.INFO,
        status=Status.OBSERVED,
        description="Observation recorded in the imported Nmap report.",
        evidence=evidence,
        recommendation=recommendation,
        check_id=check_id,
        target=target,
        confidence=confidence,
        reference=REFERENCE,
    )
