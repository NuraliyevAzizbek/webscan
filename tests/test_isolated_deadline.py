"""Use a real spawned process to exercise checkpoint recovery without networking."""

from pathlib import Path
from time import monotonic, sleep

from webscan.core.config import ScanConfig
from webscan.core.models import Finding, ScanReport, Severity, Status
from webscan.core import deadline
from webscan.reporting.scan_report import OutputFormat, render_report, write_report


def _checkpoint_then_block(target, settings, selected, deadline_at, directory):
    report = ScanReport(
        target=target,
        final_url=target,
        http_status=200,
        started_at="2026-01-01T00:00:00+00:00",
        duration_seconds=0.1,
        modules=["headers", "html"],
        findings=[
            Finding(
                "Headers",
                "MIME protection",
                Severity.LOW,
                Status.MISSING,
                "",
                "",
                "",
                check_id="HDR-004",
                target=target,
                scanner_key="headers",
            )
        ],
        errors=[],
        limitations=[],
        module_coverage={
            "headers": "COMPLETED - Available evidence evaluated",
            "html": "NOT_TESTED - Pending",
        },
        dataset_complete=False,
        source="native",
    )
    write_report(Path(directory) / "partial.json", render_report(report, OutputFormat.JSON))
    sleep(15)


def _abrupt_exit(*args):
    raise SystemExit(9)


def test_isolated_timeout_keeps_completed_checkpoint(monkeypatch):
    monkeypatch.setattr(deadline, "_scan_process", _checkpoint_then_block)
    started = monotonic()
    report = deadline.run_isolated_scan(
        "http://127.0.0.1:8765/", ScanConfig(deadline=2.0), ("headers", "html")
    )
    assert monotonic() - started < 4
    assert report.dataset_complete is False
    assert [item.check_id for item in report.findings] == ["HDR-004"]
    assert report.module_coverage["headers"].startswith("COMPLETED")
    assert report.module_coverage["html"].startswith("NOT_TESTED")
    assert "Assessment deadline exhausted." in report.errors


def test_isolated_child_failure_is_not_a_successful_empty_report(monkeypatch):
    monkeypatch.setattr(deadline, "_scan_process", _abrupt_exit)
    report = deadline.run_isolated_scan("http://127.0.0.1:8765/", ScanConfig(deadline=5), ("headers",))
    assert report.dataset_complete is False
    assert report.errors == ["Assessment worker failed."]
    assert report.module_coverage["headers"].startswith("NOT_TESTED")


def _blocking_resolver_process(*args):
    # Real child, simulated OS resolver stall; no network request is sent.
    import socket

    def resolver(*_args, **_kwargs):
        sleep(15)
        raise AssertionError("Supervisor should stop the blocked resolver")

    socket.getaddrinfo = resolver
    deadline._scan_process(*args)


def test_isolated_budget_stops_simulated_blocked_resolver(monkeypatch):
    monkeypatch.setattr(deadline, "_scan_process", _blocking_resolver_process)
    started = monotonic()
    report = deadline.run_isolated_scan("http://127.0.0.1:8765/", ScanConfig(deadline=2.0), ("headers",))
    assert monotonic() - started < 4
    assert report.dataset_complete is False
    assert "Assessment deadline exhausted." in report.errors
    assert report.module_coverage["headers"].startswith("NOT_TESTED")
