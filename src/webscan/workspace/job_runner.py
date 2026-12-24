"""Run a bounded offline HTML assessment in a disposable worker process."""

import json
import sys
from datetime import datetime, timezone
from time import monotonic

from webscan.core.models import ScanReport
from webscan.modules.document import DocumentSecurityScanner
from webscan.reporting.scan_report import OutputFormat, render_report


def main():
    request = json.load(sys.stdin)
    started = datetime.now(timezone.utc).isoformat()
    clock = monotonic()
    findings = DocumentSecurityScanner().scan_html(request["declarations"], request["origin"])
    truncated = request["truncated"]
    report = ScanReport(
        target=request["origin"],
        final_url=None,
        http_status=None,
        started_at=started,
        duration_seconds=round(monotonic() - clock, 6),
        modules=["html"],
        findings=findings,
        errors=[],
        limitations=[
            "Analyzed minimized HTML declarations. No network, browser, response headers, actual resource bytes or TLS.",
            "Additional declarations exceeded the capture limit."
            if truncated
            else "External resource origins and resource paths were pseudonymized.",
        ],
        module_coverage={
            "html": "PARTIAL - Declaration limit reached"
            if truncated
            else "COMPLETED - Minimized declarations assessed"
        },
        dataset_complete=not truncated,
        source="offline-html",
    )
    sys.stdout.write(render_report(report, OutputFormat.JSON))


if __name__ == "__main__":
    main()
