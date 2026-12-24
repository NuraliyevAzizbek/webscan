
from collections import Counter

from rich.console import Console
from rich.table import Table
from rich.text import Text

from webscan.core.models import Finding, Status, Severity


STATUS_COLORS = {
    "PASS": "green",
    "OBSERVED": "cyan",
    "MISSING": "red",
    "WARNING": "yellow",
    "SKIPPED": "dim",
    "ERROR": "bold red"
}

SEVERITY_COLORS = {
    "INFO": "cyan",
    "LOW": "yellow",
    "MEDIUM": "dark_orange",
    "HIGH": "red",
    "CRITICAL": "bold red"
}


def console_text(value: str, style: str = "") -> Text:
    printable = "".join(char if char.isprintable() or char == "\n" else " " for char in value)
    return Text(printable, style=style)


def print_findings(
    console: Console,
    findings: list[Finding],
    *,
    inventory: bool = False,
    details: bool = False,
    report_errors: int | None = None,
) -> None:
    counts = Counter(finding.status for finding in findings)
    table = Table(title="Nmap Inventory" if inventory else "Security Scan Results")
    compact = details and not inventory and console.width < 105
    show_target = inventory or (details and len({finding.target for finding in findings}) > 1)

    if not compact:
        table.add_column("ID")
    if show_target and not compact:
        table.add_column("Target", overflow="fold")
    table.add_column("Check", style="cyan", overflow="fold")
    if compact:
        table.add_column("Result", overflow="fold")
        table.add_column("Evidence and recommendation", overflow="fold")
    else:
        table.add_column("Status")
        table.add_column("Severity")
        if inventory or details:
            table.add_column("Confidence")
        table.add_column("Evidence", overflow="fold")
        table.add_column("Recommendation", overflow="fold")

    for finding in findings:

        status = Text(finding.status.value, style=STATUS_COLORS[finding.status.value])
        severity = Text(finding.severity.value, style=SEVERITY_COLORS[finding.severity.value])
        evidence = console_text(finding.evidence)
        if details:
            if finding.description and finding.description != finding.evidence:
                evidence.append_text(console_text(f"\n{finding.description}", style="dim"))
            if finding.reference:
                evidence.append_text(console_text(f"\n{finding.reference}", style="dim"))
        recommendation = console_text(
            "-" if finding.status == Status.PASS and not details else finding.recommendation or "-"
        )
        if compact:
            label = console_text(f"{finding.check_id}\n{finding.title}")
            if show_target:
                label.append_text(console_text(f"\n{finding.target}", style="dim"))
            result = Text("\n").join([status, severity, Text(f"Confidence {finding.confidence.value}", style="dim")])
            table.add_row(label, result, Text("\n").join([evidence, recommendation]))
            continue

        cells = [console_text(finding.check_id)]
        if show_target:
            cells.append(console_text(finding.target))
        cells.extend([console_text(finding.title), status, severity])
        if inventory or details:
            cells.append(Text(finding.confidence.value))
        cells.extend([
            evidence,
            recommendation,
        ])
        table.add_row(*cells)

    if findings:
        console.print(table)
    else:
        console.print("No check results emitted; review errors and module coverage.")

    if inventory:
        console.print(f"Inventory observations: {counts[Status.OBSERVED]}")
        return

    issues = [
        finding for finding in findings
        if finding.status in {
            Status.MISSING,
            Status.WARNING
        }
    ]

    risks = Counter(
        finding.severity for finding in issues
    )

    console.print("\n[bold]Scan Summary[/bold]")

    console.print(f"Total checks: {len(findings)}")
    console.print(f"[green]Passed: {counts[Status.PASS]}[/green]")
    if counts[Status.OBSERVED]:
        console.print(f"Observed: {counts[Status.OBSERVED]}")
    console.print(f"Skipped: {counts[Status.SKIPPED]}")
    console.print(f"Errors: {counts[Status.ERROR] if report_errors is None else report_errors}")
    if report_errors is not None and counts[Status.ERROR] and counts[Status.ERROR] != report_errors:
        console.print(f"Check errors: {counts[Status.ERROR]}")
    console.print(f"[yellow]Findings: {len(issues)}[/yellow]")

    risk_table = Table(title="Risk Distribution")

    risk_table.add_column("Severity")
    risk_table.add_column("Count", justify="right")

    for severity in reversed(list(Severity)):
        risk_table.add_row(
            Text(
                severity.value,
                style=SEVERITY_COLORS[severity.value]
            ),
            str(risks[severity])
        )

    console.print(risk_table)

