"""Coordinate a single target assessment and collect structured results."""

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from dataclasses import replace
from datetime import datetime, timezone
from threading import Lock
from time import monotonic, perf_counter

import requests

from webscan.core.config import ScanConfig
from webscan.core.http_client import DeadlineExceeded, HTTPClient, ResponseTooLarge
from webscan.core.models import Finding, ScanReport, Status, deduplicate_findings
from webscan.utils.url_validator import normalize_url

logger = logging.getLogger(__name__)


def run_scan(
    target: str,
    settings: ScanConfig,
    response_modules: dict[str, Callable[[requests.Response], list[Finding]]],
    tls_module: Callable[[str], list[Finding]] | None,
    client_factory: Callable[..., HTTPClient] = HTTPClient,
    *,
    deadline_at: float | None = None,
    checkpoint: Callable[[ScanReport], None] | None = None,
    parallel: bool = False,
    capture_http: bool = False,
) -> tuple[ScanReport, requests.Response | None]:
    if parallel and (deadline_at is not None or settings.deadline is not None or checkpoint is not None):
        raise ValueError("Parallel response analysis does not support assessment deadlines or checkpoints.")
    target = normalize_url(target)
    settings.check_target(target)
    started_at = datetime.now(timezone.utc).isoformat()
    started = monotonic()
    if deadline_at is None and settings.deadline is not None:
        deadline_at = started + settings.deadline
    expired = False
    response = None
    tls_diagnostics = False
    cancelled = False
    errors: list[str] = []
    findings: list[Finding] = []
    modules: list[str] = []
    timings = {}
    timing_lock = Lock()
    http_seconds = None
    module_coverage = {name: "NOT_TESTED - HTTP response unavailable" for name in response_modules}
    limitations = []
    if parallel:
        limitations.append("Parallel response analysis uses at most three workers on one captured response. TLS and external URL tools remain sequential; running workers finish before exit.")
    if response_modules or capture_http:
        limitations.append("HTTP checks use the final observed response. Links, resources and forms are analyzed from source.")
        if "response-policy" in response_modules:
            limitations.append("CORS behavior across origins and preflight requests was not tested.")
        if "html" in response_modules:
            limitations.append("Browser execution, subresource downloads and SRI digest verification were not tested.")
    if tls_module:
        module_coverage["tls"] = "NOT_TESTED - A TLS assessment was not reached"
        limitations.append("TLS results describe one negotiated connection and the observed certificate. Other supported protocols and suites were not enumerated.")

    def snapshot(*, complete: bool = False) -> ScanReport:
        return ScanReport(
            target=target,
            final_url=response.url if response is not None else None,
            http_status=response.status_code if response is not None else None,
            started_at=started_at,
            duration_seconds=round(monotonic() - started, 6),
            modules=list(modules),
            module_seconds={name: timings[name] for name in modules if name in timings},
            http_seconds=http_seconds,
            findings=deduplicate_findings(findings),
            errors=list(errors),
            limitations=list(limitations),
            module_coverage=dict(module_coverage),
            dataset_complete=complete and not (cancelled or expired),
            source="native",
            cancelled=cancelled,
            scope=list(settings.allowed_origins),
        )

    def publish() -> None:
        if checkpoint is not None:
            checkpoint(snapshot())

    def check_deadline() -> None:
        if deadline_at is not None and monotonic() >= deadline_at:
            raise DeadlineExceeded("Assessment deadline exhausted.")

    def measured(name, analyze, argument):
        start = perf_counter()
        try:
            return analyze(argument)
        finally:
            elapsed = perf_counter() - start
            with timing_lock:
                timings[name] = elapsed

    def run_module(name: str, analyze: Callable[[], list[Finding]]) -> None:
        nonlocal cancelled
        check_deadline()
        modules.append(name)
        publish()
        logger.debug("Running %s module", name)
        try:
            results = analyze()
            check_deadline()
        except DeadlineExceeded:
            module_coverage[name] = "NOT_TESTED - Deadline expired during the module"
            raise
        except KeyboardInterrupt:
            cancelled = True
            errors.append(f"{name}: Scan cancelled.")
            module_coverage[name] = "NOT_TESTED - Interrupted"
            publish()
            return
        except Exception as error:
            if deadline_at is not None and monotonic() >= deadline_at:
                module_coverage[name] = "NOT_TESTED - Deadline expired during the module"
                raise DeadlineExceeded("Assessment deadline exhausted.") from error
            logger.debug("Module %s raised %s", name, type(error).__name__)
            errors.append(f"{name}: Module failed ({type(error).__name__}).")
            module_coverage[name] = "ERROR - Module failed before returning findings"
            publish()
            return
        findings.extend(replace(item, scanner_key=name) for item in results)
        failures = [item for item in results if item.status is Status.ERROR]
        errors.extend(f"{name}: {item.title} ({item.check_id})" for item in failures)
        if failures:
            module_coverage[name] = "ERROR - Some checks could not complete"
        elif results and all(item.status is Status.SKIPPED for item in results):
            module_coverage[name] = "NOT_APPLICABLE - No checks matched the observed response"
        elif any(item.status is Status.SKIPPED for item in results):
            module_coverage[name] = "PARTIAL - Some checks were skipped"
        else:
            module_coverage[name] = "COMPLETED - Available evidence evaluated"
        publish()

    publish()
    if response_modules or capture_http:
        http_start = perf_counter()
        try:
            check_deadline()
            with client_factory(
                timeout=settings.timeout, max_redirects=settings.max_redirects,
                max_response_size=settings.max_response_size, connect_retries=settings.connect_retries,
                request_interval=settings.request_interval,
                **({"deadline_at": deadline_at} if deadline_at is not None else {}),
            ) as client:
                response = client.get(target, follow_redirects=settings.follow_redirects)
        except DeadlineExceeded:
            expired = True
        except KeyboardInterrupt:
            cancelled = True
            errors.append("HTTP assessment cancelled.")
        except ResponseTooLarge:
            errors.append("Response exceeds the configured size limit.")
        except requests.exceptions.SSLError:
            errors.append("TLS verification failed.")
            tls_diagnostics = True
        except requests.exceptions.Timeout:
            errors.append("Request timed out.")
        except requests.exceptions.TooManyRedirects:
            errors.append("Too many redirects.")
        except requests.exceptions.ConnectionError:
            errors.append("Connection failed.")
        except requests.exceptions.RequestException as error:
            errors.append(f"Request failed ({type(error).__name__}).")

        finally:
            http_seconds = perf_counter() - http_start

    publish()
    try:
        check_deadline()
        if response is not None:
            if parallel and len(response_modules) > 1 and not cancelled:
                # Only captured-response analysis is concurrent. All report
                # mutations and callbacks stay on the coordinating thread.
                pool = ThreadPoolExecutor(max_workers=min(3, len(response_modules)))
                futures = []
                try:
                    for name, analyze in response_modules.items():
                        futures.append((name, pool.submit(measured, name, analyze, response)))
                    for name, future in futures:
                        run_module(name, future.result)
                        if cancelled:
                            break
                except KeyboardInterrupt:
                    cancelled = True
                    errors.append("Parallel response analysis cancelled.")
                finally:
                    pool.shutdown(wait=True, cancel_futures=True)
                    if cancelled:
                        for name, future in futures:
                            if name not in modules and not future.cancelled():
                                modules.append(name)
                                module_coverage[name] = "NOT_TESTED - Interrupted before collecting the result"
            else:
                for name, analyze in response_modules.items():
                    if cancelled:
                        break
                    run_module(name, partial(measured, name, analyze, response))
        if not cancelled and not expired and tls_module and (response is not None or not response_modules or tls_diagnostics):
            tls_target = response.url if response is not None else target
            run_module("tls", partial(measured, "tls", tls_module, tls_target))
            if tls_target.startswith("http://"):
                module_coverage["tls"] = "NOT_APPLICABLE - The assessed URL uses HTTP"
                publish()
    except DeadlineExceeded:
        expired = True
    if expired:
        errors.append("Assessment deadline exhausted.")
        limitations.append("The cooperative deadline stopped further checks. In-progress I/O may return after the budget.")
        for name, status in module_coverage.items():
            if status.startswith("NOT_TESTED") and name not in modules:
                module_coverage[name] = "NOT_TESTED - Deadline reached before the module"

    return snapshot(complete=True), response
