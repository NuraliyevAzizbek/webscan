"""Persist opt-in snapshots and compare their observed findings."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from heapq import nlargest
from pathlib import Path
import re
from uuid import uuid4
from urllib.parse import urlsplit

from webscan.core.models import Finding, ScanReport, Status, finding_identity
from webscan.reporting.scan_report import OutputFormat, load_scan_report, render_report, write_report
from webscan.utils.url_validator import http_origin

_SNAPSHOT = re.compile(r"scan-\d{8}T\d{12}Z-[a-f0-9]{32}\.json")
_CONCERNS = {Status.MISSING, Status.WARNING}


@dataclass(frozen=True)
class HistoryEntry:
    file: str
    started_at: str
    target: str
    findings: int
    errors: int


def save_snapshot(directory: Path, report: ScanReport) -> Path:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = directory / f"scan-{stamp}-{uuid4().hex}.json"
    write_report(path, render_report(report, OutputFormat.JSON))
    return path


def recent_snapshots(directory: Path, limit: int) -> tuple[list[HistoryEntry], list[str]]:
    if not directory.is_dir():
        raise ValueError("History directory does not exist.")
    entries, errors = [], []
    paths = nlargest(limit, (
        candidate for candidate in directory.iterdir()
        if _SNAPSHOT.fullmatch(candidate.name) and not candidate.is_symlink() and candidate.is_file()
    ), key=lambda candidate: candidate.name)
    for path in paths:
        try:
            report = load_scan_report(path)
        except (ValueError, OSError):
            errors.append(path.name)
            continue
        entries.append(HistoryEntry(path.name, report.started_at, report.target,
                                    sum(report.severity_stats.values()), len(report.errors)))
    return entries, errors


@dataclass(frozen=True)
class FindingChange:
    status: str
    module: str
    check_id: str
    target: str
    title: str
    before: tuple[str, ...]
    after: tuple[str, ...]


def _page(url: str) -> tuple:
    parsed = urlsplit(url)
    if parsed.scheme in {"http", "https"} and parsed.hostname:
        return (*http_origin(url), parsed.path or "/", parsed.query)
    return (url,)


def compare_reports(before: ScanReport, after: ScanReport) -> list[FindingChange]:
    if _page(before.target) != _page(after.target):
        raise ValueError("Reports must describe the same target URL.")
    if before.final_url and after.final_url and _page(before.final_url) != _page(after.final_url):
        raise ValueError("Reports reached different final URLs.")

    def index(report: ScanReport) -> dict:
        buckets = defaultdict(list)
        for finding in report.findings:
            module, target, check, subject = finding_identity(finding)
            buckets[module, _page(target), check, subject].append(finding)
        return buckets

    def concern_state(items: list[Finding]) -> tuple[str, ...]:
        return tuple(sorted({
            f"{item.status.value}/{item.severity.value}/{item.confidence.value}" for item in items
            if item.status in _CONCERNS
        }))

    def assessment_known(items: list[Finding], report: ScanReport, reference: Finding) -> bool:
        if items:
            return all(item.status in {Status.PASS, Status.OBSERVED} for item in items)
        return (
            report.dataset_complete is True
            and before.http_status == after.http_status
            and report.module_coverage.get(reference.scanner_key, "").startswith("COMPLETED -")
        )

    previous, current = index(before), index(after)
    changes = []
    for key in dict.fromkeys([*previous, *current]):
        prior_items, new_items = previous.get(key, []), current.get(key, [])
        prior, new = concern_state(prior_items), concern_state(new_items)
        if prior == new:
            continue
        reference = next(item for item in [*new_items, *prior_items] if item.status in _CONCERNS)
        if prior and new:
            status = "CHANGED"
        elif new:
            status = "ADDED" if assessment_known(prior_items, before, reference) else "UNVERIFIED_BASELINE"
        else:
            status = "NO_LONGER_OBSERVED" if assessment_known(new_items, after, reference) else "UNVERIFIED_CURRENT"
        changes.append(FindingChange(status, reference.module, key[2], reference.target,
                                     reference.title, prior, new))
    return changes
