"""Bounded same-origin assessment using the native scanner."""

from dataclasses import dataclass, replace
from pathlib import Path
from time import monotonic, sleep
from urllib.parse import urlsplit

from webscan.core.config import ScanConfig
from webscan.core.models import ScanReport
from webscan.core.scanner import run_scan
from webscan.utils.url_validator import normalize_url, normalized_origin

MAX_PAGES = 20
MAX_BYTES = 65536


def read_pages(path: Path, target: str, settings: ScanConfig) -> list[str]:
    settings.check_target(target)
    origin = normalized_origin(target)
    if not path.is_file():
        raise ValueError("--pages-file requires a regular file.")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("--pages-file exceeds 64 KiB.")
    pages = []
    seen = set()
    count = 0
    for number, line in enumerate(data.decode("utf-8-sig").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        count += 1
        if count > MAX_PAGES:
            raise ValueError(f"At most {MAX_PAGES} pages are allowed.")
        if not line.lower().startswith(("https://", "http://")):
            raise ValueError(f"Line {number}: absolute HTTP(S) URL required.")
        url = normalize_url(line)
        if normalized_origin(url) != origin:
            raise ValueError(f"Line {number}: cross-origin page blocked.")
        settings.check_target(url)
        parts = urlsplit(url)
        key = (parts.path or "/", parts.query)
        if key not in seen:
            pages.append(url.partition("#")[0])
            seen.add(key)
    if not pages:
        raise ValueError("--pages-file contains no URLs.")
    return pages


@dataclass
class Observation:
    report: ScanReport

    @property
    def timings(self) -> dict[str, float]:
        return self.report.module_seconds


@dataclass
class Assessment:
    origin: Observation
    pages: list[Observation]
    duration: float


def assess_pages(
    target,
    pages,
    settings,
    response_modules,
    tls_module,
    *,
    client_factory,
    deadline_at,
    parallel,
    progress,
    sslyze_tool=None,
    tool_timeout=90,
):
    started = monotonic()
    origin = normalized_origin(target)
    if not 1 <= len(pages) <= MAX_PAGES or not response_modules:
        raise ValueError("A bounded page list and response modules are required.")
    for url in pages:
        settings.check_target(url)
        if normalized_origin(url) != origin:
            raise ValueError("Cross-origin page blocked.")
    report, _ = run_scan(
        origin,
        settings,
        {},
        tls_module,
        deadline_at=deadline_at,
    )
    if sslyze_tool:
        from webscan.integrations.url_assessment import add_evidence

        report = add_evidence(
            report,
            direct=[("sslyze", sslyze_tool)],
            imports={},
            timeout=tool_timeout,
            deadline_at=deadline_at,
        )
    shared = Observation(report)
    results = []
    batch = []
    batch_bytes = 0
    use_batch = "zap" in response_modules and len(pages) > 1 and deadline_at is None
    if use_batch:
        response_modules = {k: v for k, v in response_modules.items() if k != "zap"}
    for index, url in enumerate(pages, 1):
        if report.cancelled or (deadline_at is not None and monotonic() >= deadline_at):
            break
        if index > 1 and settings.request_interval:
            delay = settings.request_interval
            if deadline_at is not None:
                delay = min(delay, max(0, deadline_at - monotonic()))
            try:
                sleep(delay)
            except KeyboardInterrupt:
                shared.report = replace(
                    shared.report,
                    cancelled=True,
                    dataset_complete=False,
                    errors=[*shared.report.errors, "Assessment cancelled."],
                )
                break
            if deadline_at is not None and monotonic() >= deadline_at:
                break
        progress(index, len(pages))
        report, response = run_scan(
            url,
            settings,
            response_modules,
            None,
            client_factory=client_factory,
            deadline_at=deadline_at,
            parallel=parallel,
            capture_http=use_batch,
        )
        observation = Observation(report)
        results.append(observation)
        if use_batch:
            report.module_coverage["zap"] = "NOT_TESTED - Response unavailable or cancelled"
            if response is not None and not report.cancelled:
                size = len(response.content)
                if batch and (
                    batch_bytes + size > 8 * 1024 * 1024 or any(r.url == response.url for _, r in batch)
                ):
                    _flush_zap(shared, batch, tool_timeout)
                    batch = []
                    batch_bytes = 0
                batch.append((observation, response))
                batch_bytes += size
                if shared.report.cancelled:
                    break
    if batch and not report.cancelled and not shared.report.cancelled:
        _flush_zap(shared, batch, tool_timeout)
    return Assessment(shared, results, monotonic() - started)


def _flush_zap(shared, batch, timeout):
    from webscan.integrations.url_assessment import zap_batch

    begin = monotonic()
    failure = None
    try:
        records = zap_batch([response for _, response in batch], timeout)
    except KeyboardInterrupt:
        shared.report = replace(shared.report, cancelled=True, dataset_complete=False)
        failure = "Cancelled"
    except Exception as error:
        failure = f"Passive HAR session failed ({type(error).__name__})"
    elapsed = monotonic() - begin
    shared.timings["zap"] = shared.timings.get("zap", 0) + elapsed
    for obs, response in batch:
        page = obs.report
        page.modules.append("zap")
        if failure:
            page.errors.append("zap: " + failure)
            page.module_coverage["zap"] = "ERROR - " + failure
            obs.report = replace(page, dataset_complete=False)
            continue
        entries = records[response.url]
        page.findings.extend(entries)
        page.module_coverage["zap"] = (
            "PARTIAL - Passive captured-response analysis"
            if entries
            else "NOT_TESTED - No page-specific alert evidence returned"
        )
        page.limitations.append("ZAP ran on a shared offline capture. Session time is in the origin summary.")
