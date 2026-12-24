"""Optional process-isolated deadline for the existing single-response assessment.

The child runs exactly the existing native modules. Private, atomically replaced
JSON checkpoints contain report data only, not a serialized HTTP response.
"""

from dataclasses import replace
from datetime import datetime, timezone
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from webscan.core.config import ScanConfig
from webscan.core.models import ScanReport
from webscan.reporting.scan_report import OutputFormat, load_scan_report, render_report, write_report
from webscan.utils.url_validator import normalize_url


def _scan_process(
    target: str,
    settings: ScanConfig,
    selected: tuple[str, ...],
    deadline_at: float,
    directory: Path,
    local_lab: bool = False,
) -> None:
    # Import the canonical registry here to keep the ordinary CLI path unchanged.
    from webscan.cli import MODULES, TLSSecurityScanner
    from webscan.core.http_client import HTTPClient
    from webscan.core.scanner import run_scan

    def checkpoint(report: ScanReport) -> None:
        write_report(directory / "partial.json", render_report(report, OutputFormat.JSON))

    try:
        client_factory = HTTPClient
        if local_lab:
            from webscan.core.lab import DirectLabHTTPClient, lab_origin

            target = lab_origin(target)
            client_factory = DirectLabHTTPClient
        response_modules = {
            name: factory().scan for name in selected if (factory := MODULES[name][1]) is not None
        }
        tls_module = (
            TLSSecurityScanner(timeout=settings.timeout, deadline_at=deadline_at).scan
            if "tls" in selected
            else None
        )
        report, _ = run_scan(
            target,
            settings,
            response_modules,
            tls_module,
            deadline_at=deadline_at,
            checkpoint=checkpoint,
            client_factory=client_factory,
        )
        write_report(directory / "final.json", render_report(report, OutputFormat.JSON))
    except Exception:
        # No raw error/URL/response or credentials in stderr. Parent retains the last valid checkpoint.
        raise SystemExit(1) from None


def _stop(process) -> bool:
    if process.is_alive():
        process.terminate()
        process.join(timeout=0.25)
    if process.is_alive():
        process.kill()
        process.join(timeout=0.5)
    return not process.is_alive()


def run_isolated_scan(
    target: str, settings: ScanConfig, selected: tuple[str, ...], *, local_lab: bool = False
) -> ScanReport:
    """Supervise one native assessment and keep the last fully committed checkpoint."""
    from webscan.cli import MODULES

    target = normalize_url(target)
    if local_lab:
        from webscan.core.lab import lab_origin

        target = lab_origin(target)
        if settings.follow_redirects or settings.connect_retries or not settings.require_scope:
            raise ValueError("Laboratory assessment requires explicit scope without redirects or retries.")
    settings.check_target(target)
    if settings.deadline is None:
        raise ValueError("--strict-deadline requires --deadline or a configured deadline.")
    if not selected or len(set(selected)) != len(selected) or any(name not in MODULES for name in selected):
        raise ValueError("Select valid native assessment modules.")
    started_at = datetime.now(timezone.utc).isoformat()
    started = monotonic()
    deadline_at = started + settings.deadline
    result = ScanReport(
        target=target,
        final_url=None,
        http_status=None,
        started_at=started_at,
        duration_seconds=0,
        modules=[],
        findings=[],
        errors=[],
        limitations=[],
        module_coverage={name: "NOT_TESTED - Assessment not reached" for name in selected},
        dataset_complete=False,
        source="native",
        scope=list(settings.allowed_origins),
    )
    reason = None
    stopped = True
    with TemporaryDirectory(prefix="webscan-native-") as temporary:
        directory = Path(temporary)
        args = (target, settings, selected, deadline_at, directory)
        if local_lab:
            args = (*args, True)
        process = get_context("spawn").Process(target=_scan_process, args=args, daemon=True)
        try:
            process.start()
            process.join(timeout=max(0.0, deadline_at - monotonic()))
            if process.is_alive():
                reason = "Assessment deadline exhausted."
            elif process.exitcode != 0:
                reason = "Assessment worker failed."
        except KeyboardInterrupt:
            reason = "Assessment cancelled."
        except (OSError, RuntimeError):
            reason = "Could not start or supervise the assessment worker."
        finally:
            if process.pid is not None:
                stopped = _stop(process)
                if stopped:
                    process.close()

        if reason is None:
            try:
                result = load_scan_report(directory / "final.json")
            except ValueError:
                reason = "Assessment worker did not produce a valid completed report."
        if reason is not None:
            try:
                result = load_scan_report(directory / "partial.json")
            except ValueError:
                pass
            coverage = {
                key: (
                    "NOT_TESTED - Assessment ended before check completed"
                    if value.startswith("NOT_TESTED")
                    else value
                )
                for key, value in result.module_coverage.items()
            }
            result = replace(
                result,
                dataset_complete=False,
                cancelled=reason == "Assessment cancelled.",
                errors=[*result.errors, reason],
                module_coverage=coverage,
                limitations=[*result.limitations, "Only fully committed checkpoints are included."],
            )
        if not stopped:
            result = replace(
                result,
                dataset_complete=False,
                errors=[*result.errors, "The OS did not confirm worker termination."],
            )
    return replace(
        result,
        started_at=started_at,
        duration_seconds=round(monotonic() - started, 6),
        limitations=[
            *result.limitations,
            "Process-isolated budget includes worker startup; process cleanup and report export may add time.",
        ],
    )
