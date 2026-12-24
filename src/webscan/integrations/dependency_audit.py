"""Local Python inventory and explicitly authorized vulnerability-advisory auditing."""

import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from importlib import metadata
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from webscan.core.models import Confidence, Finding, ScanReport, Severity, Status
from webscan.utils.report_input import unique_report_fields
from webscan.utils.url_validator import normalize_url

MAX_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 1500
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+!~-]{0,159}")
PACKAGE = re.compile(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9][A-Za-z0-9_.:+!~-]{0,159}")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")


def _token(value, pattern=TOKEN):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError("Invalid dependency identifier or version.")
    return value


def _read(path):
    if not path.is_file():
        raise ValueError("Expected a regular local audit report.")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Dependency report exceeds 8 MiB.")
    try:
        return json.loads(raw, object_pairs_hook=unique_report_fields)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError("Invalid dependency JSON.") from error


def _finding(target, package, version, advisory=None, fixed=(), severity=Severity.INFO):
    identity = hashlib.sha256(f"{package.lower()}\0{version}\0{advisory or ''}".encode()).hexdigest()
    return Finding(
        module="dependencies",
        scanner_key="dependencies",
        title="Reported dependency advisory" if advisory else "Installed dependency inventory",
        severity=severity,
        status=Status.WARNING if advisory else Status.OBSERVED,
        confidence=Confidence.MEDIUM if advisory else Confidence.HIGH,
        description="Advisory source match; application reachability and exploitability are not established."
        if advisory
        else "Package and version reported by the selected evidence source.",
        evidence=f"{package} {version}"
        + (f"; advisory {advisory}" if advisory else "")
        + (f"; reported fixed versions: {', '.join(fixed)}" if fixed else ""),
        recommendation="Review the upstream advisory, applicability and compatible fixed version."
        if advisory
        else "Maintain an inventory and audit the deployed environment.",
        check_id="DEP-002" if advisory else "DEP-001",
        target=target,
        subject=identity,
    )


def _report(target, findings, source, limitations, skipped=0):
    if len(findings) > MAX_RECORDS:
        raise ValueError("Dependency evidence exceeds 1500 records.")
    return ScanReport(
        target=target,
        final_url=None,
        http_status=None,
        started_at=datetime.now(timezone.utc).isoformat(),
        duration_seconds=None,
        modules=["dependencies"],
        findings=findings,
        errors=[],
        limitations=[
            "The operator associates this inventory with the saved asset; deployment identity was not verified.",
            *limitations,
            f"Skipped or unavailable package records: {skipped}.",
        ],
        module_coverage={"dependencies": "PARTIAL - " + source + "; no reachability analysis"},
        dataset_complete=False,
        source="offline:dependencies",
    )


def inventory_environment(target):
    target = normalize_url(target)
    inventory = {}
    skipped = 0
    for dist in metadata.distributions():
        try:
            name, version = _token(dist.metadata["Name"]), _token(dist.version)
        except (ValueError, KeyError, TypeError):
            skipped += 1
            continue
        inventory[(re.sub(r"[-_.]+", "-", name.lower()), version)] = name
        if len(inventory) > MAX_RECORDS:
            raise ValueError("Environment inventory exceeds the package limit.")
    findings = [_finding(target, name, version) for (_, version), name in sorted(inventory.items())]
    return _report(
        target,
        findings,
        "Installed environment inventory",
        ["No advisory service queried. Absence of advisories is not a clean bill of health."],
        skipped,
    )


def load_pip_audit(path, target):
    target = normalize_url(target)
    data = _read(path)

    items = data.get("dependencies") if isinstance(data, dict) else data

    if not isinstance(items, list) or len(items) > MAX_RECORDS:
        raise ValueError("Expected a bounded pip-audit dependency array.")

    inventory = {}
    advisories = {}
    skipped = 0
    records_seen = 0

    for entry in items:
        if not isinstance(entry, dict):
            raise ValueError("Invalid pip-audit dependency record.")

        if entry.get("skip_reason"):
            skipped += 1
            continue

        name = _token(entry.get("name"))
        version = _token(entry.get("version"))

        name = re.sub(r"[-_.]+", "-", name.lower())

        vulns = entry.get("vulns")

        if not isinstance(vulns, list):
            raise ValueError("Expected pip-audit vulnerabilities array.")

        records_seen += 1 + len(vulns)

        if records_seen > MAX_RECORDS:
            raise ValueError("Dependency evidence exceeds 1500 records.")

        inventory[(name, version)] = None

        for vuln in vulns:
            if not isinstance(vuln, dict) or not isinstance(
                vuln.get("fix_versions", []), list
            ):
                raise ValueError("Invalid pip-audit advisory.")

            advisory = _token(vuln.get("id"), ID)

            fixed = tuple(
                _token(v)
                for v in vuln.get("fix_versions", [])[:20]
            )

            key = (name, version, advisory)

            advisories.setdefault(key, set()).update(fixed)

    findings = [
        _finding(target, name, version)
        for name, version in inventory
    ]

    for (name, version, advisory), fixed in advisories.items():
        findings.append(
            _finding(
                target,
                name,
                version,
                advisory,
                tuple(sorted(fixed))
            )
        )

    return _report(
        target,
        findings,
        "Supplied pip-audit report",
        ["Source advisory IDs and fix versions only; severity is not scored by this adapter."],
        skipped,
    )


def load_trivy(path, target):
    target = normalize_url(target)
    data = _read(path)
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        raise ValueError("Expected Trivy JSON with a Results array.")
    findings = []
    ignored = 0
    for result in data["Results"]:
        if not isinstance(result, dict):
            raise ValueError("Invalid Trivy result.")
        if result.get("Class") not in {"lang-pkgs", "os-pkgs"}:
            ignored += 1
            continue
        vulns = result.get("Vulnerabilities") or []
        if not isinstance(vulns, list):
            raise ValueError("Invalid Trivy vulnerability array.")
        for vuln in vulns:
            if not isinstance(vuln, dict):
                raise ValueError("Invalid Trivy vulnerability record.")
            name = _token(vuln.get("PkgName"), PACKAGE)
            version = _token(vuln.get("InstalledVersion"))
            advisory = _token(vuln.get("VulnerabilityID"), ID)
            severity = Severity.__members__.get(str(vuln.get("Severity", "")).upper(), Severity.INFO)
            findings.append(_finding(target, name, version, advisory, severity=severity))
            if len(findings) > MAX_RECORDS:
                raise ValueError("Dependency evidence exceeds 1500 records.")
    return _report(
        target,
        findings,
        "Supplied Trivy package advisories",
        ["Only package advisory records are read; severity is source-reported, not independently scored."],
        ignored,
    )


def audit_environment(target, timeout=120):
    """Call pip-audit on installed local packages only; no fixes or arbitrary arguments."""
    if find_spec("pip_audit") is None:
        raise ValueError("Install the optional webscan[audit] dependencies first.")
    with TemporaryDirectory(prefix="webscan-dependency-") as temporary:
        output = Path(temporary) / "audit.json"
        command = [
            sys.executable,
            "-m",
            "pip_audit",
            "--local",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "--desc",
            "off",
            "--aliases",
            "off",
            "--timeout",
            "10",
        ]
        try:
            with (
                output.open("wb") as stream,
                subprocess.Popen(
                    command,
                    stdout=stream,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    cwd=temporary,
                ) as child,
            ):
                deadline = monotonic() + timeout
                try:
                    while child.poll() is None:
                        if monotonic() >= deadline or output.stat().st_size > MAX_BYTES:
                            raise ValueError("Dependency audit exceeded time or output limits.")
                        sleep(0.1)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
                if child.returncode not in {0, 1}:
                    raise ValueError("pip-audit did not return a usable result.")
            report = load_pip_audit(output, target)
            from dataclasses import replace

            return replace(
                report,
                source="native:dependency-audit",
                limitations=[
                    *report.limitations,
                    "pip-audit ran against the selected Python runtime; external advisory availability and freshness are not guaranteed.",
                ],
            )
        except OSError as error:
            raise ValueError("Could not run the dependency auditor.") from error


def load_inventory(path, target, kind):
    """Read a bounded pinned inventory without invoking any package manager."""
    target = normalize_url(target)
    packages = set()
    skipped = 0
    if kind == "requirements":
        if not path.is_file():
            raise ValueError("Expected a regular requirements file.")
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Requirements file exceeds 8 MiB.")
        rows = []
        for line in raw.decode("utf-8-sig").splitlines():
            line = line.partition("#")[0].strip()
            if not line:
                continue
            match = re.fullmatch(r"([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9!+_.-]+)", line)
            rows.append(match.groups() if match else None)
            if len(rows) > MAX_RECORDS:
                raise ValueError("Too many dependency records.")
    else:
        data = _read(path)
        if not isinstance(data, dict):
            raise ValueError("Expected an inventory object.")
        if kind == "sbom" and data.get("bomFormat") == "CycloneDX" and isinstance(data.get("components"), list):
            rows = []
            for entry in data["components"]:
                if not isinstance(entry, dict):
                    raise ValueError("Invalid component.")
                if entry.get("type") != "library" or not entry.get("version"):
                    rows.append(None)
                    continue
                group = entry.get("group")
                name = _token(entry.get("name"), PACKAGE)
                if group:
                    name = _token(group, PACKAGE) + "/" + name
                rows.append((name, entry["version"]))
        elif kind == "lock" and isinstance(data.get("default"), dict):
            rows = []
            for name, entry in data["default"].items():
                version = entry.get("version") if isinstance(entry, dict) else None
                rows.append((name, version[2:]) if isinstance(version, str) and version.startswith("==") else None)
        else:
            raise ValueError("Expected CycloneDX JSON or Pipfile.lock default packages.")
    if len(rows) > MAX_RECORDS:
        raise ValueError("Too many dependency records.")
    for row in rows:
        if not row:
            skipped += 1
            continue
        name, version = row
        if kind != "sbom":
            name = re.sub("[-_.]+", "-", _token(name).lower())
        packages.add((name, _token(version)))
    if not packages:
        raise ValueError("No supported pinned packages found.")
    findings = [_finding(target, name, version) for name, version in sorted(packages)]
    for item in findings:
        item.title = "Declared package inventory"
        item.subject = hashlib.sha256(f"{kind}\0{item.evidence}".encode()).hexdigest()
    return _report(target, findings, "Supplied " + kind,
                   ["No packages installed or queried. Declarations do not establish deployment or exposure."], skipped)
