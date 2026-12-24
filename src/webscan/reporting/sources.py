"""Shared allowlist of offline report sources."""

from enum import Enum

from webscan.integrations.nmap_xml import load_nmap_scan_report
from webscan.integrations.tool_reports import (
    load_nikto_report, load_nuclei_report, load_sqlmap_report, load_sslyze_report, load_whatweb_report,
)
from webscan.integrations.zap_json import load_zap_report
from webscan.reporting.scan_report import load_scan_report


class ReportSource(str, Enum):
    WEBSCAN = "webscan"
    ZAP = "zap"
    NMAP = "nmap"
    NIKTO = "nikto"
    NUCLEI = "nuclei"
    SSLYZE = "sslyze"
    WHATWEB = "whatweb"
    SQLMAP = "sqlmap"


REPORT_LOADERS = {
    ReportSource.WEBSCAN: load_scan_report,
    ReportSource.ZAP: load_zap_report,
    ReportSource.NMAP: load_nmap_scan_report,
    ReportSource.NIKTO: load_nikto_report,
    ReportSource.NUCLEI: load_nuclei_report,
    ReportSource.SSLYZE: load_sslyze_report,
    ReportSource.WHATWEB: load_whatweb_report,
    ReportSource.SQLMAP: load_sqlmap_report,
}
