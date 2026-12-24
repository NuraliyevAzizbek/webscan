import json
import logging
import re
from dataclasses import asdict, replace
from datetime import datetime, timezone
from importlib.metadata import version as package_version
from importlib.util import find_spec
from pathlib import Path
from time import monotonic

import requests
import typer
from rich.console import Console
from rich.table import Table

from webscan import __version__
from webscan.core.config import ScanConfig, load_config
from webscan.core.deadline import run_isolated_scan
from webscan.core.http_client import HTTPClient
from webscan.core.models import ScanReport, Severity, Status, correlate_captured_headers, deduplicate_findings
from webscan.core.scanner import run_scan
from webscan.integrations.nmap_xml import NmapReportError, load_nmap_report
from webscan.integrations.nmap_lab import LAB_PORTS, inventory_lab
from webscan.modules.cookies import CookieSecurityScanner
from webscan.modules.document import DocumentSecurityScanner
from webscan.modules.headers import SecurityHeadersScanner
from webscan.modules.response_policy import ResponsePolicyScanner
from webscan.modules.tls import TLSSecurityScanner
from webscan.reporting.console_report import console_text, print_findings
from webscan.reporting.privacy import SENSITIVE, public_report, redact
from webscan.reporting.history import compare_reports, recent_snapshots, save_snapshot
from webscan.reporting.scan_report import (
    OutputFormat, load_scan_report, render_report, write_report,
)
from webscan.reporting.sources import REPORT_LOADERS, ReportSource
from webscan.utils.url_validator import normalize_url, normalized_origin
from webscan.workspace.commands import DEFAULT_DATABASE, workspace
from webscan.utils.integrity import verify_local_integrity

app = typer.Typer(name="webscan", help="Hybrid Web Vulnerability Scanner", no_args_is_help=True)
app.add_typer(workspace, name="workspace")
console = Console()
error_console = Console(stderr=True)

MODULES = {
    "headers": ("HTTP security headers and technology disclosures", lambda: SecurityHeadersScanner()),
    "cookies": ("Cookie attributes and transport", lambda: CookieSecurityScanner()),
    "tls": ("Negotiated TLS and certificate analysis", None),
    "response-policy": ("Observed CORS and shared-cache policy", lambda: ResponsePolicyScanner()),
    "html": ("HTML resources, mixed content, integrity metadata and password forms", lambda: DocumentSecurityScanner()),
}


def _fail(message: str) -> None:
    error_console.print(console_text(redact(message), style="red"))
    raise typer.Exit(code=1)


def _selected_modules(names: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    if not names:
        return tuple(MODULES)
    unknown = sorted(set(names) - MODULES.keys())
    if unknown:
        raise ValueError(f"Unknown modules: {', '.join(unknown)}. Use webscan modules to list supported modules.")
    return tuple(dict.fromkeys(names))


def _settings(path: Path | None) -> ScanConfig:
    settings = load_config(path)
    _selected_modules(settings.modules)
    return settings


def _print_http(response: requests.Response, show_headers: bool) -> None:
    table = Table(title="HTTP Response Information")
    table.add_column("Property")
    table.add_column("Value", overflow="fold")
    for key, value in {
        "URL": redact(response.url),
        "Status Code": str(response.status_code),
        "Response Time": f"{response.elapsed.total_seconds():.3f} s",
        "Server": redact(response.headers.get("Server", "Unknown")),
        "Content-Type": redact(response.headers.get("Content-Type", "Unknown")),
        "Response Size": f"{len(response.content):,} bytes",
        "Redirects Followed": str(len(response.history)),
    }.items():
        table.add_row(console_text(key), console_text(value))
    console.print(table)

    if show_headers:
        headers = Table(title="Response Headers")
        headers.add_column("Header")
        headers.add_column("Value", overflow="fold")
        secret_headers = re.compile(r"cookie|authorization|token|secret|password|api[-_]?key|signature", re.IGNORECASE)
        url_headers = {"location", "content-location", "link", "refresh", "referer", "referrer"}
        for key, value in response.headers.items():
            masked = secret_headers.search(key) or SENSITIVE.search(key) or key.lower() in url_headers
            headers.add_row(console_text(key), console_text("[REDACTED]" if masked else redact(value)))
        console.print(headers)


def _validate_output(output_format: OutputFormat, output: Path | None) -> None:
    if output_format is OutputFormat.PDF and output is None:
        raise ValueError("PDF export requires --output PATH.")
    if output_format is OutputFormat.TERMINAL and output is not None:
        raise ValueError("--output requires a non-terminal --format.")


def _print_timings(report: ScanReport) -> None:
    if report.http_seconds is not None:
        console.print(console_text(f"HTTP total: {report.http_seconds:.6f}s"))
    if report.module_seconds:
        times = ", ".join(f"{name} {seconds:.6f}s" for name, seconds in report.module_seconds.items())
        console.print(console_text(f"Module times: {times}"))


def _emit(result: ScanReport, output_format: OutputFormat, output: Path | None) -> None:
    result = public_report(result)
    if output_format is OutputFormat.TERMINAL:
        console.print(console_text(f"Target: {result.target}"))
        if result.final_url is not None:
            console.print(console_text(f"Final URL: {result.final_url} | HTTP status: {result.http_status}"))
        if result.duration_seconds is None:
            console.print(console_text(f"Source timestamp: {result.started_at} | Duration: unavailable"))
        else:
            console.print(console_text(f"Started: {result.started_at} | Duration: {result.duration_seconds:.3f} s"))
        console.print(console_text(f"Modules attempted: {', '.join(result.modules) or 'None'}"))
        _print_timings(result)
        console.print(console_text(result.summary))
        if result.source:
            console.print(console_text(f"Source: {result.source}"))
        print_findings(console, result.findings, details=True, report_errors=len(result.errors))
        for name, coverage in result.module_coverage.items():
            console.print(console_text(f"{name}: {coverage}"))
        for error in result.errors:
            console.print(console_text(error, style="red"))
        for limitation in result.limitations:
            console.print(console_text(limitation, style="dim"))
        return
    rendered = render_report(result, output_format)
    if output is not None:
        write_report(output, rendered)
        return
    if isinstance(rendered, str):
        typer.echo(rendered, nl=False)


def _captured_coverage(result: ScanReport) -> ScanReport:
    if "playwright" in result.module_coverage:
        result = replace(result, limitations=[*result.limitations,
            "Playwright: offline static DOM only; JavaScript, downloads and network requests disabled."],
            module_coverage={**result.module_coverage,
                "playwright": ("PARTIAL - Offline static DOM" if result.module_coverage.get("playwright", "").startswith("COMPLETED")
                               else result.module_coverage.get("playwright", "NOT_TESTED"))})
    if "zap" in result.module_coverage:
        result = replace(result, limitations=[*result.limitations,
            "ZAP: passive rules on one captured HTTP message, without replay, crawling or active checks."],
            module_coverage={**result.module_coverage,
                "zap": ("PARTIAL - Passive captured-response analysis" if result.module_coverage.get("zap", "").startswith("COMPLETED")
                        else result.module_coverage.get("zap", "NOT_TESTED"))})
    if "nuclei" in result.module_coverage:
        result = replace(result, limitations=[*result.limitations,
            "Nuclei: fixed offline header and cookie declaration checks; no active templates or CVE assessment."],
            module_coverage={**result.module_coverage,
                "nuclei": ("PARTIAL - Fixed offline header rules" if result.module_coverage.get("nuclei", "").startswith("COMPLETED")
                           else result.module_coverage.get("nuclei", "NOT_TESTED"))})
    return correlate_captured_headers(result)


@app.command()
def scan(
    url: str,
    profile: str | None = typer.Option(None, "--profile", help="quick, standard or passive. Explicit tools remain opt-in."),
    pages_file: Path | None = typer.Option(None, "--pages-file", help="Up to 20 absolute same-origin URLs, one per line."),
    timeout: float | None = typer.Option(None, "--timeout", min=0.1, max=120.0),
    deadline: float | None = typer.Option(None, "--deadline", min=0.1, max=600.0, help="Cooperative total assessment budget."),
    strict_deadline: bool = typer.Option(False, "--strict-deadline", help="Stop the isolated assessment worker at the total deadline."),
    follow_redirects: bool | None = typer.Option(None, "--follow-redirects/--no-follow-redirects"),
    show_headers: bool = typer.Option(False, "--show-headers", help="Display response headers with secrets redacted."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable diagnostic logging."),
    config_file: Path | None = typer.Option(None, "--config", help="Path to a JSON configuration file."),
    modules: list[str] | None = typer.Option(None, "--module", "-m", help="Select a module. Repeat to select several."),
    parallel: bool = typer.Option(False, "--parallel", help="Analyze the captured HTTP response with up to three workers; network tools remain sequential."),
    security_headers: bool = typer.Option(False, "--security-headers", "-sh", help="Check security headers of the supplied URL."),
    cookies: bool = typer.Option(False, "--cookies", "-ck", help="Check cookie attributes."),
    native_tls: bool = typer.Option(False, "--native-tls", "-tls", help="Check the negotiated TLS connection."),
    html: bool = typer.Option(False, "--html", "-html", help="Analyze static HTML declarations."),
    response_policy: bool = typer.Option(False, "--response-policy", "-rp", help="Analyze observed CORS and cache policy."),
    sslyze: bool = typer.Option(False, "--sslyze", "-ssl", help="Inventory the supplied HTTPS endpoint with SSLyze."),
    whatweb: bool = typer.Option(False, "--whatweb", "-w", help="WhatWeb technology signatures (aggression 1)."),
    playwright: bool = typer.Option(False, "--playwright", "-pw", help="Offline Chromium DOM from the fetched page; no JavaScript."),
    nmap_report: Path | None = typer.Option(None, "--nmap-report", "-n", help="Import matching Nmap XML (IP URL required). No scan."),
    sqlmap_report: Path | None = typer.Option(None, "--sqlmap-report", "-sq", help="Import matching SQLMap CSV. No scan."),
    zap_passive: bool = typer.Option(False, "--zap", "-z", help="Run ZAP passive rules on the fetched response; no replay."),
    zap_report: Path | None = typer.Option(None, "--zap-report", help="Import matching ZAP JSON. No scan."),
    nuclei_passive: bool = typer.Option(False, "--nuclei", "-nu", help="Run fixed passive Nuclei rules on the captured response."),
    nuclei_report: Path | None = typer.Option(None, "--nuclei-report", help="Import matching Nuclei JSONL. No scan."),
    nikto_report: Path | None = typer.Option(None, "--nikto-report", "-nk", help="Import matching Nikto JSON. No scan."),
    dependency_report: Path | None = typer.Option(None, "--dependency-report", "-d", help="Import supplied pip-audit JSON. Deployment identity unverified."),
    confirm_authorized: bool = typer.Option(False, "--confirm-authorized", help="Confirm authorization for external URL tool execution."),
    output_format: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    min_severity: Severity | None = typer.Option(None, "--min-severity", case_sensitive=False),
    history_dir: Path | None = typer.Option(None, "--history", help="Save an unfiltered snapshot in this directory."),
    max_response_bytes: int | None = typer.Option(None, "--max-response-bytes", min=1, max=32 * 1024 * 1024),
    workspace_target: int | None = typer.Option(None, "--workspace-target", min=1, help="Import the unfiltered report into a saved workspace target."),
    username: str | None = typer.Option(None, "--username", help="Local workspace account for automatic import."),
    database: Path = typer.Option(DEFAULT_DATABASE, "--db"),
) -> None:
    """Assess a URL with selected native checks, opt-in tools and supplied evidence."""
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING, format="[%(levelname)s] %(message)s")
    logging.getLogger("urllib3").setLevel(logging.ERROR)

    try:
        target = normalize_url(url)
    except ValueError as error:
        _fail(f"Invalid URL: {error}")

    destination = actor = None
    try:
        settings = _settings(config_file)
        if timeout is not None:
            settings = replace(settings, timeout=timeout)
        if deadline is not None:
            settings = replace(settings, deadline=deadline)
        if follow_redirects is not None:
            settings = replace(settings, follow_redirects=follow_redirects)
        if max_response_bytes is not None:
            settings = replace(settings, max_response_size=max_response_bytes)
        aliases = [name for name, enabled in (
            ("headers", security_headers), ("cookies", cookies), ("tls", native_tls),
            ("html", html), ("response-policy", response_policy),
        ) if enabled]
        if profile:
            if modules or aliases or settings.modules:
                raise ValueError("Choose a profile or individual native modules.")
            if profile == "quick":
                aliases = ["headers", "cookies", "response-policy"]
            elif profile == "standard":
                aliases = list(MODULES)
            elif profile == "passive":
                aliases = [name for name in MODULES if name != "tls"]
                playwright = zap_passive = nuclei_passive = True
            else:
                raise ValueError("Expected --profile quick, standard or passive.")
        imports = {name: path for name, path in (
            ("nmap", nmap_report), ("sqlmap", sqlmap_report), ("zap", zap_report),
            ("nuclei", nuclei_report), ("nikto", nikto_report), ("dependencies", dependency_report),
        ) if path is not None}
        extras = bool(sslyze or whatweb or playwright or zap_passive or nuclei_passive or imports)
        selected = (_selected_modules([*(modules or []), *aliases])
                    if modules or aliases else (() if extras else _selected_modules(settings.modules)))
        if extras:
            if nuclei_passive and nuclei_report is not None:
                raise ValueError("Select Nuclei execution or report import, not both.")
            if zap_passive and zap_report is not None:
                raise ValueError("Select ZAP execution or report import, not both.")
            if (sslyze or whatweb) and not confirm_authorized:
                raise ValueError("Confirm authorization with --confirm-authorized for SSLyze or WhatWeb.")
            if strict_deadline or workspace_target is not None:
                raise ValueError("Extra URL tools/imports do not support strict-deadline or automatic workspace import.")
            if settings.follow_redirects:
                raise ValueError("Extra URL tools require redirects to remain disabled.")
            if settings.modules and not (modules or aliases):
                raise ValueError("Use explicit --module or short flags when combining configured native modules with extra tools.")
        settings.check_target(target)
        _validate_output(output_format, output)
        if parallel and (strict_deadline or settings.deadline is not None):
            raise ValueError("--parallel cannot be combined with an assessment deadline; per-tool --timeout still applies.")
        if history_dir is not None and history_dir.exists() and not history_dir.is_dir():
            raise ValueError("--history must point to a directory.")
        if show_headers and output_format is not OutputFormat.TERMINAL:
            raise ValueError("--show-headers requires terminal output.")
        if strict_deadline and settings.deadline is None:
            raise ValueError("--strict-deadline requires --deadline or a configured deadline.")
        if strict_deadline and show_headers:
            raise ValueError("--show-headers is unavailable in process-isolated mode.")
        if (workspace_target is None) != (username is None):
            raise ValueError("Provide both --workspace-target and --username, or neither.")
        if pages_file is not None:
            from webscan.core.pages import read_pages
            if strict_deadline or show_headers or workspace_target or imports or whatweb:
                raise ValueError("--pages-file does not support strict deadlines, header display, workspace, imports or WhatWeb.")
            if not any(MODULES[name][1] for name in selected) and not (playwright or zap_passive or nuclei_passive):
                raise ValueError("--pages-file requires a response module such as --security-headers.")
            try:
                if output is not None and output.resolve() == pages_file.resolve():
                    raise ValueError("Output must differ from --pages-file.")
                pages = read_pages(pages_file, target, settings)
            except OSError as error:
                raise ValueError(f"Cannot read --pages-file: {error}") from error
        if workspace_target is not None:
            from webscan.workspace.commands import authorized_native_target
            destination, actor = authorized_native_target(database, workspace_target, username, target)
    except ValueError as error:
        _fail(str(error))

    deadline_at = monotonic() + settings.deadline if settings.deadline is not None else None
    if strict_deadline:
        with error_console.status("Assessing target in an isolated process..."):
            result, response = run_isolated_scan(target, settings, selected), None
    else:
        response_modules = {
            name: factory().scan for name in selected if (factory := MODULES[name][1]) is not None
        }
        if playwright:
            from webscan.integrations.url_assessment import browser_findings
            response_modules["playwright"] = lambda response: browser_findings(
                response, timeout=min(settings.timeout, 30.0))
        if zap_passive:
            from webscan.integrations.url_assessment import zap_findings
            response_modules["zap"] = lambda response: zap_findings(
                response, timeout=min(timeout or 90, max(0.1, deadline_at - monotonic()))
                if deadline_at is not None else timeout or 90)
        if nuclei_passive:
            from webscan.integrations.url_assessment import nuclei_findings
            response_modules["nuclei"] = lambda response: nuclei_findings(
                response, timeout=min(timeout or 30, max(0.1, deadline_at - monotonic()))
                if deadline_at is not None else timeout or 30)
        tls_options = {"deadline_at": deadline_at} if deadline_at is not None else {}
        tls_module = TLSSecurityScanner(timeout=settings.timeout, **tls_options).scan if "tls" in selected else None
        if pages_file is not None:
            from webscan.core.pages import assess_pages
            from webscan.integrations.url_assessment import sslyze_url
            from webscan.reporting.pages import render_pages, summarize, summary_text

            assessment = assess_pages(
                target, pages, settings, response_modules, tls_module, client_factory=HTTPClient,
                deadline_at=deadline_at, parallel=parallel,
                progress=lambda i, total: typer.echo(f"Page {i}/{total}", err=True),
                sslyze_tool=sslyze_url if sslyze else None,
                tool_timeout=settings.timeout if timeout is not None else 90,
            )
            for page in assessment.pages:
                page.report = public_report(_captured_coverage(page.report))
            assessment.origin.report = public_report(assessment.origin.report)
            safe_urls = list(map(redact, pages))
            data = summarize(assessment, safe_urls, min_severity)
            if history_dir is not None:
                from webscan.reporting.pages import combine_pages
                try:
                    unfiltered = data if min_severity is None else summarize(assessment, safe_urls, None)
                    snapshot = save_snapshot(history_dir, combine_pages(unfiltered))
                    error_console.print(console_text(f"History snapshot: {snapshot}"))
                except (OSError, ValueError) as error:
                    _fail(f"Could not save history: {error}")
            if output_format is OutputFormat.TERMINAL:
                for observation in [assessment.origin, *assessment.pages]:
                    report = observation.report.filtered(min_severity)
                    console.print(console_text(f"{report.target} | HTTP {report.http_status or '-'} | {report.summary}"))
                    _print_timings(report)
                    if report.findings:
                        print_findings(console, report.findings, details=False, report_errors=len(report.errors))
                    for message in report.errors:
                        console.print(console_text(message, style="red"))
            else:
                try:
                    content = render_pages(data, assessment, min_severity, output_format)
                    if output is None:
                        typer.echo(content, nl=False)
                    else:
                        write_report(output, content)
                except (ValueError, OSError) as error:
                    _fail(f"Could not export report: {error}")
            typer.echo(summary_text(data), err=True)
            if any(obs.report.cancelled for obs in [assessment.origin, *assessment.pages]):
                raise typer.Exit(code=130)
            if data["errors"]:
                raise typer.Exit(code=1)
            return
        with error_console.status("Assessing target..."):
            result, response = run_scan(target, settings, response_modules, tls_module, client_factory=HTTPClient, deadline_at=deadline_at, **({"parallel": True} if parallel else {}))
    if extras:
        from webscan.integrations.url_assessment import add_evidence, sslyze_url, whatweb_url
        direct = [(name, fn) for name, enabled, fn in (
            ("sslyze", sslyze, sslyze_url), ("whatweb", whatweb, whatweb_url),
        ) if enabled]
        result = _captured_coverage(result)
        with error_console.status("Collecting selected tool observations and evidence..."):
            result = add_evidence(result, direct=direct, imports=imports,
                                  timeout=(settings.timeout if timeout is not None else 90), deadline_at=deadline_at)
        result = replace(result, scope=[normalized_origin(target)])
    result = replace(result, module_coverage={
        **{name: result.module_coverage.get(name, "NOT_TESTED - Module was not selected") for name in MODULES},
        **result.module_coverage,
    })

    try:
        if history_dir is not None:
            snapshot = save_snapshot(history_dir, public_report(result))
            error_console.print(console_text(f"History snapshot: {snapshot}"))
        if output_format is OutputFormat.TERMINAL:
            console.print(console_text(f"WebScan v{__version__}", style="bold cyan"))
            if response is not None:
                _print_http(response, show_headers)
        _emit(result.filtered(min_severity), output_format, output)
    except (ValueError, OSError) as error:
        _fail(f"Could not export report: {error}")

    if destination is not None:
        try:
            from webscan.workspace.commands import import_local_snapshot
            content = render_report(result, OutputFormat.JSON)
            assert isinstance(content, str)
            row, created = import_local_snapshot(destination, actor, "webscan", content.encode("utf-8"))
            error_console.print(f"{'Imported' if created else 'Existing'} workspace scan {row.pk}.")
        except (ValueError, OSError) as error:
            _fail(f"Report produced, but workspace import failed: {error}")
    if result.errors:
        if output_format is OutputFormat.TERMINAL:
            console.print("[yellow]Scan completed with errors.[/yellow]")
        raise typer.Exit(code=130 if result.cancelled else 1)
    if output_format is OutputFormat.TERMINAL:
        console.print("[green]Scan completed.[/green]")


@app.command()
def tls(
    url: str,
    timeout: float | None = typer.Option(None, "--timeout", min=0.1, max=120.0),
    deadline: float | None = typer.Option(None, "--deadline", min=0.1, max=600.0),
    strict_deadline: bool = typer.Option(False, "--strict-deadline", help="Stop the isolated assessment worker at the total deadline."),
    config_file: Path | None = typer.Option(None, "--config", help="Path to a JSON configuration file."),
) -> None:
    """Analyze the observed TLS connection and certificate."""
    try:
        target = normalize_url(url)
    except ValueError as error:
        _fail(f"Invalid URL: {error}")
    try:
        settings = _settings(config_file)
        if timeout is not None:
            settings = replace(settings, timeout=timeout)
        if deadline is not None:
            settings = replace(settings, deadline=deadline)
        settings.check_target(target)
        if strict_deadline and settings.deadline is None:
            raise ValueError("--strict-deadline requires --deadline or a configured deadline.")
    except ValueError as error:
        _fail(str(error))
    if strict_deadline:
        with error_console.status("Analyzing SSL/TLS in an isolated process..."):
            result = run_isolated_scan(target, settings, ("tls",))
    else:
        deadline_at = monotonic() + settings.deadline if settings.deadline is not None else None
        scanner = TLSSecurityScanner(timeout=settings.timeout, deadline_at=deadline_at)
        with error_console.status("Analyzing SSL/TLS..."):
            result, _ = run_scan(target, settings, {}, scanner.scan, deadline_at=deadline_at)
    _emit(result, OutputFormat.TERMINAL, None)
    if result.errors:
        raise typer.Exit(code=130 if result.cancelled else 1)


def _tool_status():
    from webscan.integrations.tools import executable, whatweb_directory

    def status(available):
        return "Available" if available else "Missing dependency"

    yield "SSLyze", "Direct TLS, opt-in", status(find_spec("sslyze"))
    yield "WhatWeb", "Direct URL, opt-in", status(
        executable("bundle") and (whatweb_directory() / "whatweb").is_file()
    )
    yield "Playwright", "Offline DOM package", status(find_spec("playwright"))
    yield "ZAP", "Passive HAR", status(executable("zap"))
    yield "Nuclei", "Passive response", status(executable("nuclei"))
    for name in ("Nmap", "SQLMap", "Nikto"):
        yield name, "External import only", "Available"
        yield name, "Local lab executable", status(executable(name.lower()))
    yield "pip-audit", "Local environment, opt-in", status(find_spec("pip_audit"))


@app.command()
def modules() -> None:
    """List assessment modules."""
    table = Table(title="WebScan Modules")
    table.add_column("Module")
    table.add_column("Coverage")
    table.add_column("Installation")
    for name, (description, _) in MODULES.items():
        table.add_row(name, description, "Available")
    for row in _tool_status():
        table.add_row(*row)
    console.print(table)


@app.command()
def config(
    file: Path | None = typer.Option(None, "--file"),
    target: str | None = typer.Option(None, "--target", help="Check target scope without connecting."),
) -> None:
    """Validate a configuration file or show defaults."""
    try:
        settings = _settings(file)
        if target is not None:
            settings.check_target(normalize_url(target))
    except ValueError as error:
        _fail(str(error))
    typer.echo(json.dumps(asdict(settings), indent=2))


@app.command()
def history(directory: Path, limit: int = typer.Option(20, "--limit", min=1, max=100)) -> None:
    """List recent snapshots from a local history directory."""
    try:
        snapshots, invalid = recent_snapshots(directory, limit)
    except (ValueError, OSError) as error:
        _fail(str(error))
    if snapshots:
        table = Table(title="Scan History")
        for column in ("Started", "Target", "Concerns", "Errors", "File"):
            table.add_column(column, overflow="fold")
        for item in snapshots:
            table.add_row(*(console_text(value) for value in (
                redact(item.started_at), redact(item.target), str(item.findings), str(item.errors), item.file,
            )))
        console.print(table)
    else:
        console.print("No readable scan snapshots found.")
    for name in invalid:
        error_console.print(console_text(f"Invalid history snapshot: {name}", style="yellow"))


@app.command()
def compare(before: Path, after: Path, as_json: bool = typer.Option(False, "--json")) -> None:
    """Compare concerns in two saved WebScan reports for the same page."""
    try:
        changes = compare_reports(public_report(load_scan_report(before)), public_report(load_scan_report(after)))
    except (ValueError, OSError) as error:
        _fail(str(error))
    if as_json:
        typer.echo(json.dumps({"changes": [asdict(item) for item in changes]}, indent=2))
    elif changes:
        table = Table(title="Observed Finding Changes")
        for column in ("Change", "Check", "Finding", "Before", "After"):
            table.add_column(column, overflow="fold")
        for item in changes:
            table.add_row(*(console_text(value) for value in (
                item.status, item.check_id, item.title, ", ".join(item.before) or "-", ", ".join(item.after) or "-",
            )))
        console.print(table)
    else:
        console.print("No changes in comparable concern states.")


@app.command()
def sri(resource: Path, integrity: str = typer.Option(..., "--integrity")) -> None:
    """Verify SRI metadata against the exact bytes of a local file."""
    try:
        algorithm, matches = verify_local_integrity(resource, integrity)
    except (ValueError, OSError) as error:
        _fail(str(error))
    if not matches:
        _fail(f"Local integrity mismatch ({algorithm}).")
    console.print(console_text(f"Local integrity verified ({algorithm})."))


@app.command("inspect-html")
def inspect_html(
    source: Path,
    origin: str = typer.Option(..., "--origin", help="Original page URL for resolving relative declarations."),
    output_format: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format"),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Assess a local HTML or captured DOM file without opening a browser."""
    try:
        target = normalize_url(origin)
        _validate_output(output_format, output)
        if not source.is_file():
            raise ValueError("Source must be a regular local HTML file.")
        limit = 5 * 1024 * 1024
        with source.open("rb") as stream:
            content = stream.read(limit + 1)
        if len(content) > limit:
            raise ValueError("HTML file exceeds 5 MiB.")
        findings = deduplicate_findings([
            replace(item, scanner_key="html", description=(
                "Observed in the supplied HTML source."
                if item.description == "Observed in the fetched HTML source." else item.description
            ))
            for item in DocumentSecurityScanner().scan_html(content.decode("utf-8-sig"), target)
        ])
        result = ScanReport(
            target=target, final_url=None, http_status=None, started_at=datetime.now(timezone.utc).isoformat(),
            duration_seconds=None, modules=["Local HTML inspection"], findings=findings, errors=[],
            limitations=["The supplied HTML or captured DOM was inspected offline. Response headers, browser execution and network activity were outside this inspection."],
            module_coverage={"html": "PARTIAL - Declaration limit reached" if any(item.status is Status.SKIPPED for item in findings)
                             else "IMPORTED - Supplied HTML declarations evaluated"},
            source="offline-html",
        )
        _emit(result, output_format, output)
    except (ValueError, OSError) as error:
        _fail(str(error))


@app.command("inspect-browser")
def inspect_browser(
    dom: Path = typer.Argument(..., help="Saved UTF-8 browser DOM."),
    har: Path = typer.Argument(..., help="Saved browser HAR capture."),
    origin: str = typer.Option(..., "--origin", help="Original page URL."),
    page_id: str | None = typer.Option(None, "--page-id", help="Select one page in a multi-page HAR."),
    output_format: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format"),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Analyze supplied browser evidence and exact encoded SRI response bytes offline."""
    from webscan.modules.browser_capture import analyze_capture

    try:
        _validate_output(output_format, output)
        result = analyze_capture(dom, har, origin, page_id)
        _emit(result, output_format, output)
    except (OSError, ValueError) as error:
        _fail(str(error))


@app.command("dependencies")
def dependencies(
    origin: str = typer.Option(..., "--origin"),
    pip_audit_report: Path | None = typer.Option(None, "--pip-audit-report"),
    trivy_report: Path | None = typer.Option(None, "--trivy-report"),
    requirements: Path | None = typer.Option(None, "--requirements", help="Local exact Python pins."),
    lock: Path | None = typer.Option(None, "--pipfile-lock", help="Local Pipfile.lock default packages."),
    sbom: Path | None = typer.Option(None, "--sbom", help="Local CycloneDX JSON libraries."),
    audit_env: bool = typer.Option(False, "--audit-env"),
    confirm_advisory_query: bool = typer.Option(False, "--confirm-advisory-query"),
    output_format: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format"),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Inventory installed dependencies or assess their supplied/queried advisories."""
    from webscan.integrations.dependency_audit import (
        audit_environment, inventory_environment, load_inventory, load_pip_audit, load_trivy,
    )
    try:
        _validate_output(output_format, output)
        sources = [(kind, path) for kind, path in (("requirements", requirements), ("lock", lock), ("sbom", sbom))
                   if path is not None]
        if len(sources) + sum((pip_audit_report is not None, trivy_report is not None, audit_env)) > 1:
            raise ValueError("Choose one dependency evidence source.")
        if sources:
            kind, path = sources[0]
            result = load_inventory(path, origin, kind)
        elif audit_env:
            if not confirm_advisory_query:
                raise ValueError("Confirm external package/version advisory queries with --confirm-advisory-query.")
            result = audit_environment(origin)
        elif pip_audit_report is not None:
            result = load_pip_audit(pip_audit_report, origin)
        elif trivy_report is not None:
            result = load_trivy(trivy_report, origin)
        else:
            result = inventory_environment(origin)
        _emit(result, output_format, output)
    except (ValueError, OSError) as error:
        _fail(str(error))


@app.command("tls-lab")
def tls_lab(
    origin: str,
    confirm: bool = typer.Option(False, "--confirm-local-lab"),
    timeout: int = typer.Option(90, "--timeout", min=5, max=120),
    output_format: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    target_id: int | None = typer.Option(None, "--workspace-target", min=1),
    username: str | None = typer.Option(None, "--username"),
    database: Path = typer.Option(DEFAULT_DATABASE, "--db"),
) -> None:
    """Inventory SSLyze protocol and certificate results on the fixed HTTPS laboratory."""
    from webscan.core.lab import lab_origin
    from webscan.integrations.sslyze_lab import inventory_tls_lab
    from webscan.workspace.commands import authorized_native_target, import_local_snapshot
    try:
        _validate_output(output_format, output)
        if not confirm:
            raise ValueError("Confirm your own laboratory with --confirm-local-lab.")
        origin = lab_origin(origin)
        if (target_id is None) != (username is None):
            raise ValueError("Provide target ID and username together.")
        if target_id is not None:
            target, actor = authorized_native_target(database, target_id, username, origin)
            if origin not in target.project.configuration.allowed_origins:
                raise ValueError("An explicit project scope is required.")
        content, result = inventory_tls_lab(origin, timeout)
        if target_id is not None:
            scan, _ = import_local_snapshot(
                target,
                actor,
                "sslyze",
                content,
                require_explicit_scope=True,
                local_lab_mode="tls",
            )
            error_console.print(f"Saved TLS inventory {scan.pk}.")
        _emit(result, output_format, output)
    except (ValueError, OSError) as error:
        _fail(str(error))


@app.command("unified-report")
def unified_report(
    manifest: Path,
) -> None:
    """Generate combined JSON and HTML security reports."""

    from webscan.reporting.unified_report import (
        generate_unified_report,
    )

    try:
        json_path, html_path, report = (
            generate_unified_report(manifest)
        )

        summary = report["summary"]

        typer.echo("Unified Security Report")
        typer.echo(
            f"Modules: {summary['total_modules']}"
        )
        typer.echo(
            f"Completed: {summary['completed_modules']}"
        )
        typer.echo(
            f"Incomplete: {summary['incomplete_modules']}"
        )
        typer.echo(
            f"Total records: {summary['total_records']}"
        )
        typer.echo(
            f"Status distribution: "
            f"{summary['status_distribution']}"
        )
        typer.echo(f"JSON: {json_path}")
        typer.echo(f"HTML: {html_path}")

    except (ValueError, OSError, KeyError, TypeError) as error:
        _fail(str(error))


@app.command("unified-lab")
def unified_lab(
    confirm: bool = typer.Option(
        False,
        "--confirm-local-lab",
    ),
    confirm_advisory_query: bool = typer.Option(
        False,
        "--confirm-advisory-query",
    ),
) -> None:
    """Execute all registered laboratory integrations."""

    from webscan.core.unified_engine import run_unified_lab

    try:

        if not confirm:
            raise ValueError(
                "Confirm your own laboratories with "
                "--confirm-local-lab."
            )

        manifest_path, manifest = run_unified_lab(
            confirm_advisory_query=confirm_advisory_query,
            on_progress=typer.echo,
        )

        summary = manifest["summary"]

        typer.echo("")
        typer.echo("Unified Scan Summary")
        typer.echo(f"Total: {summary['total']}")
        typer.echo(f"Completed: {summary['completed']}")
        typer.echo(f"Failed: {summary['failed']}")
        typer.echo(
            f"Duration: {manifest['duration_seconds']} s"
        )
        typer.echo(f"Manifest: {manifest_path}")

        if summary["failed"]:
            raise typer.Exit(code=1)

    except (ValueError, OSError) as error:
        _fail(str(error))

@app.command("whatweb-lab")
def whatweb_lab(
    origin: str,
    confirm: bool = typer.Option(
        False,
        "--confirm-local-lab",
    ),
    timeout: int = typer.Option(
        60,
        "--timeout",
        min=10,
        max=120,
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TERMINAL,
        "--format",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
    ),
) -> None:
    """Run WhatWeb technology inventory on the local lab."""

    from webscan.integrations.whatweb_lab import assess_whatweb_lab

    try:
        _validate_output(output_format, output)

        if not confirm:
            raise ValueError(
                "Confirm your own laboratory with "
                "--confirm-local-lab."
            )

        result = assess_whatweb_lab(
            origin,
            timeout=timeout,
        )

        _emit(result, output_format, output)

    except (ValueError, OSError) as error:
        _fail(str(error))


@app.command("sqlmap-lab")
def sqlmap_lab(
    origin: str,
    confirm: bool = typer.Option(
        False,
        "--confirm-local-lab",
    ),
    timeout: int = typer.Option(
        120,
        "--timeout",
        min=30,
        max=180,
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TERMINAL,
        "--format",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
    ),
) -> None:
    """Run SQLMap detection in the local SQLite laboratory."""

    from webscan.integrations.sqlmap_lab import assess_sqlmap_lab

    try:
        _validate_output(output_format, output)

        if not confirm:
            raise ValueError(
                "Confirm your own laboratory with "
                "--confirm-local-lab."
            )

        result = assess_sqlmap_lab(
            origin,
            timeout=timeout,
        )

        _emit(result, output_format, output)

    except (ValueError, OSError) as error:
        _fail(str(error))


@app.command("nikto-lab")
def nikto_lab(
    origin: str,
    confirm: bool = typer.Option(
        False,
        "--confirm-local-lab",
    ),
    timeout: int = typer.Option(
        90,
        "--timeout",
        min=10,
        max=120,
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TERMINAL,
        "--format",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
    ),
) -> None:
    """Run a Nikto header assessment of the local lab."""

    from webscan.integrations.nikto_lab import assess_nikto_lab

    try:
        _validate_output(output_format, output)

        if not confirm:
            raise ValueError(
                "Confirm your own laboratory with "
                "--confirm-local-lab."
            )

        result = assess_nikto_lab(
            origin,
            timeout=timeout,
        )

        _emit(result, output_format, output)

    except (ValueError, OSError) as error:
        _fail(str(error))


@app.command("nuclei-lab")
def nuclei_lab(
    origin: str,
    confirm: bool = typer.Option(
        False,
        "--confirm-local-lab",
    ),
    timeout: int = typer.Option(
        60,
        "--timeout",
        min=5,
        max=120,
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TERMINAL,
        "--format",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
    ),
) -> None:
    """Run a Nuclei configuration assessment of the local lab."""

    from webscan.integrations.nuclei_lab import assess_nuclei_lab

    try:
        _validate_output(output_format, output)

        if not confirm:
            raise ValueError(
                "Confirm your own laboratory with "
                "--confirm-local-lab."
            )

        result = assess_nuclei_lab(
            origin,
            timeout=timeout,
        )

        _emit(result, output_format, output)

    except (ValueError, OSError) as error:
        _fail(str(error))


@app.command("zap-lab")
def zap_lab(
    origin: str,
    confirm: bool = typer.Option(
        False,
        "--confirm-local-lab",
    ),
    timeout: int = typer.Option(
        180,
        "--timeout",
        min=30,
        max=300,
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TERMINAL,
        "--format",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
    ),
) -> None:
    """Run an automated passive ZAP laboratory assessment."""

    from webscan.integrations.zap_lab import assess_zap_lab

    try:
        _validate_output(output_format, output)

        if not confirm:
            raise ValueError(
                "Confirm your own laboratory with "
                "--confirm-local-lab."
            )

        result = assess_zap_lab(
            origin,
            timeout=timeout,
        )

        _emit(result, output_format, output)

    except (ValueError, OSError) as error:
        _fail(str(error))


@app.command("browser-lab")
def browser_lab(
    origin: str,
    confirm: bool = typer.Option(False, "--confirm-local-lab"),
    timeout: int = typer.Option(20, "--timeout", min=5, max=30),
    output_format: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    target_id: int | None = typer.Option(None, "--workspace-target", min=1),
    username: str | None = typer.Option(None, "--username"),
    database: Path = typer.Option(DEFAULT_DATABASE, "--db"),
) -> None:
    """Render an owned fixed loopback lab in a mediated offline Chromium context."""
    from webscan.core.lab import lab_origin
    from webscan.integrations.browser_lab import assess_browser_lab
    from webscan.workspace.commands import authorized_native_target, import_local_snapshot

    try:
        _validate_output(output_format, output)
        if not confirm:
            raise ValueError("Confirm your own laboratory with --confirm-local-lab.")
        origin = lab_origin(origin)
        if (target_id is None) != (username is None):
            raise ValueError("Provide both --workspace-target and --username, or neither.")
        if target_id is not None:
            target, actor = authorized_native_target(database, target_id, username, origin)
            if origin not in target.project.configuration.allowed_origins:
                raise ValueError("An explicit project scope is required.")
        result = assess_browser_lab(origin, timeout)
        if target_id is not None:
            data = render_report(result, OutputFormat.JSON)
            scan, _ = import_local_snapshot(target, actor, "webscan", data.encode("utf-8"), require_explicit_scope=True)
            error_console.print(f"Saved browser assessment {scan.pk}.")
        _emit(result, output_format, output)
    except (ValueError, OSError) as error:
        _fail(str(error))


@app.command()
def report(
    source: Path,
    source_format: ReportSource = typer.Option(ReportSource.WEBSCAN, "--source-format"),
    output_format: OutputFormat = typer.Option(OutputFormat.TERMINAL, "--format"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    min_severity: Severity | None = typer.Option(None, "--min-severity", case_sensitive=False),
) -> None:
    """Render a WebScan report or a supported external report file."""
    try:
        _validate_output(output_format, output)
        result = REPORT_LOADERS[source_format](source)
        _emit(result.filtered(min_severity), output_format, output)
    except (ValueError, OSError) as error:
        _fail(str(error))


@app.command()
def doctor() -> None:
    """Check installed dependencies and report capabilities."""
    table = Table(title="WebScan Environment · installation checks only")
    table.add_column("Component")
    table.add_column("Status")
    for component in ("webscan", "requests", "cryptography", "typer", "rich"):
        table.add_row(component, package_version(component))
    table.add_row("PDF export", "Available" if find_spec("reportlab") else "Install webscan[pdf]")
    table.add_row("Nmap", "XML import available")
    from shutil import which
    table.add_row("Nmap local lab", "Available" if which("nmap") else "Nmap executable not found")
    table.add_row("ZAP", "Traditional JSON import available")
    table.add_row("Browser lab package", "Available" if find_spec("playwright") else "Install webscan[browser]")
    table.add_row("SSLyze local lab", "Available" if find_spec("sslyze") else "Install webscan[tls-lab]")
    table.add_row("Dependency auditor", "Available" if find_spec("pip_audit") else "Install webscan[audit]")
    for tool, mode, availability in _tool_status():
        table.add_row(f"{tool} ({mode})", availability)
    table.add_row("External report import", "Nikto, Nuclei, SQLMap, SSLyze and WhatWeb")
    console.print(table)


@app.command()
def nmap(report: Path = typer.Argument(..., help="Path to an existing Nmap XML report.")) -> None:
    """Import an Nmap XML report as network inventory."""
    try:
        findings = load_nmap_report(report)
    except NmapReportError as error:
        _fail(str(error))
    if not findings:
        console.print("The report contains no detailed host records.")
        return
    print_findings(console, findings, inventory=True)


@app.command("nmap-lab")
def nmap_lab(
    output: Path = typer.Option(..., "--output", "-o", help="Save the original Nmap XML report."),
    ports: list[int] | None = typer.Option(None, "--port", help="Repeat to select a documented lab port."),
    timeout: int = typer.Option(45, "--timeout", min=5, max=120),
    confirm: bool = typer.Option(False, "--confirm-local-lab", help="Confirm this is your own local laboratory."),
    target_id: int | None = typer.Option(None, "--workspace-target", min=1),
    username: str | None = typer.Option(None, "--username"),
    database: Path = typer.Option(Path("webscan-workspace/workspace.sqlite3"), "--db"),
) -> None:
    """Automatically inventory the fixed loopback laboratory and save/import real Nmap XML."""
    if not confirm:
        _fail("Confirm your local laboratory with --confirm-local-lab.")
    if (target_id is None) != (username is None):
        _fail("Provide both --workspace-target and --username, or neither.")
    if ports and any(port not in LAB_PORTS for port in ports):
        _fail("Choose only the documented lab ports: " + ", ".join(map(str, LAB_PORTS)))
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        _fail("Choose a new XML output path in an existing directory.")
    target = actor = None
    try:
        if target_id is not None:
            from webscan.workspace.commands import authorized_import_target
            from webscan.utils.url_validator import http_origin
            target, actor = authorized_import_target(database, target_id, username)
            if http_origin(target.origin)[1] != "127.0.0.1":
                raise ValueError("The workspace target must be a literal loopback laboratory origin.")
        content, findings = inventory_lab(ports, timeout=timeout)
        # Exclusive creation avoids overwriting previously saved scan evidence.
        import os
        with open(output, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
            stream.write(content)
        print_findings(console, findings, inventory=True)
        console.print("Service labels are port-table estimates, not verified identities.")
        console.print(console_text(f"Saved original Nmap XML: {output}"))
        if target is not None:
            from webscan.workspace.commands import import_local_snapshot
            record, created = import_local_snapshot(target, actor, "nmap", content)
            console.print(f"{'Imported' if created else 'Existing'} scan {record.pk}.")
    except (OSError, ValueError) as error:
        _fail(str(error))


@app.command()
def version() -> None:
    """Show WebScan version."""
    console.print(f"WebScan v{__version__}")


@app.command("discover")
def discover_pages(
    url: str,
    html_file: Path | None = typer.Option(None, "--html-file", help="Saved UTF-8 HTML for this URL."),
    sitemap: Path | None = typer.Option(None, "--sitemap", help="Supplied local XML urlset."),
    config_file: Path | None = typer.Option(None, "--config"),
    approve: list[str] | None = typer.Option(None, "--approve", help="Exact reviewed URL. Repeat for each page."),
    output: Path | None = typer.Option(None, "--output", "-o", help="New approved pages file."),
) -> None:
    """Review local same-origin links. Does not fetch pages or submit forms."""
    from webscan.core.discovery import discover
    try:
        rows = discover(url, _settings(config_file), html_file, sitemap)
        selected = set(approve or [])
        if bool(selected) != bool(output) or selected - {row["url"] for row in rows}:
            raise ValueError("Use exact --approve URLs with --output.")
        if output:
            with output.open("x", encoding="utf-8") as stream:
                for row in rows:
                    if row["url"] in selected:
                        stream.write(row["url"] + "\n")
                        row["state"] = "approved"
        typer.echo(json.dumps(rows, indent=2))
    except (OSError, ValueError) as error:
        _fail(str(error))


if __name__ == "__main__":
    app()
