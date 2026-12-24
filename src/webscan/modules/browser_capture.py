"""Evaluate explicitly supplied browser DOM and HAR evidence offline."""

import base64
import binascii
import json
from collections import Counter
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import new, sha256
from hmac import compare_digest
from pathlib import Path
from urllib.parse import urldefrag

from webscan.core.models import Confidence, Finding, ScanReport, Severity, Status, deduplicate_findings
from webscan.modules.document import DocumentParser, DocumentSecurityScanner, _DeclarationLimit, _resolve
from webscan.modules.response_policy import CORS_REFERENCE, ResponsePolicyScanner
from webscan.utils.integrity import integrity_digests
from webscan.utils.report_input import unique_report_fields
from webscan.utils.url_validator import http_origin, normalize_url

MAX_HAR_BYTES = 16 * 1024 * 1024
MAX_DOM_BYTES = 5 * 1024 * 1024
MAX_ENTRIES = 5000
MAX_BODY = 2 * 1024 * 1024
MAX_HEADERS = 256
SIZES = {"sha256": 32, "sha384": 48, "sha512": 64}


def _read_file(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise ValueError("Capture must be a regular local file.")
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Capture exceeds the supported size limit.")
    return raw


def _load_har(path: Path, page_id: str | None) -> list[dict]:
    try:
        data = json.loads(_read_file(path, MAX_HAR_BYTES), object_pairs_hook=unique_report_fields)
        entries = data["log"]["entries"]
    except (KeyError, TypeError, UnicodeError, ValueError, RecursionError) as error:
        raise ValueError("Invalid or oversized HAR capture.") from error
    if (
        not isinstance(entries, list)
        or len(entries) > MAX_ENTRIES
        or not all(isinstance(e, dict) for e in entries)
    ):
        raise ValueError("HAR must contain at most 5000 valid entry objects.")
    if any(e.get("pageref") is not None and not isinstance(e.get("pageref"), str) for e in entries):
        raise ValueError("Invalid HAR page reference.")
    pages = {e.get("pageref") for e in entries if isinstance(e.get("pageref"), str)}
    if page_id is not None:
        if page_id not in pages:
            raise ValueError("The requested HAR page ID was not found.")
        entries = [entry for entry in entries if entry.get("pageref") == page_id]
    elif len(pages) > 1 or (pages and any(e.get("pageref") not in pages for e in entries)):
        raise ValueError("Multiple or mixed HAR pages: specify --page-id.")
    return entries


def _url(value: object) -> str | None:
    if not isinstance(value, str) or not value.startswith(("http://", "https://")) or len(value) > 4096:
        return None
    try:
        return urldefrag(normalize_url(value))[0]
    except ValueError:
        return None


def _headers(message: dict) -> dict[str, list[str]]:
    raw = message.get("headers", [])
    if not isinstance(raw, list) or len(raw) > MAX_HEADERS:
        return {}
    output: dict[str, list[str]] = {}
    for header in raw:
        if not isinstance(header, dict):
            continue
        key, value = header.get("name"), header.get("value")
        if isinstance(key, str) and isinstance(value, str) and len(key) < 256 and len(value) <= 8192:
            output.setdefault(key.lower(), []).append(value.strip())
    return output


def _single(headers, name):
    values = headers.get(name, [])
    return values[0] if len(values) == 1 else None


def _body(response: dict) -> bytes | None:
    if response.get("status") != 200 or _headers(response).get("content-range") or response.get("_error"):
        return None
    content = response.get("content")
    if not isinstance(content, dict) or content.get("encoding") != "base64":
        return None
    text = content.get("text")
    size = content.get("size")
    if not isinstance(text, str) or len(text) > (MAX_BODY * 4 // 3 + 4):
        return None
    try:
        body = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        return None
    # Require a complete size-consistent capture. Text-only HAR content is not exact bytes.
    if type(size) is not int or size != len(body) or len(body) > MAX_BODY:
        return None
    return body


def analyze_capture(dom: Path, har: Path, target: str, page_id: str | None = None) -> ScanReport:
    target = normalize_url(target)
    target_key = _url(target)
    if target_key is None:
        raise ValueError("Expected a valid HTTP(S) page URL.")
    try:
        html = _read_file(dom, MAX_DOM_BYTES).decode("utf-8-sig")
    except UnicodeError as error:
        raise ValueError("DOM capture must be UTF-8.") from error
    entries = _load_har(har, page_id)
    responses: dict[str, list[dict]] = {}
    cors: dict[tuple[str, str], set[tuple[str, str, bool]]] = {}
    preflight = 0
    statuses = Counter()
    origins = set()
    for entry in entries:
        request, response = entry.get("request"), entry.get("response")
        if not isinstance(request, dict) or not isinstance(response, dict):
            continue
        url = _url(request.get("url"))
        method, status = request.get("method"), response.get("status")
        if url and type(status) is int and 100 <= status < 600:
            statuses[status] += 1
            origins.add(http_origin(url))
        if url is None or not isinstance(method, str) or type(status) is not int or not 200 <= status < 300:
            continue
        if method == "GET":
            responses.setdefault(url, []).append(response)
        if http_origin(url) != http_origin(target_key):
            continue
        request_headers, response_headers = _headers(request), _headers(response)
        origin = _single(request_headers, "origin")
        allowed = _single(response_headers, "access-control-allow-origin")
        if not origin or not ResponsePolicyScanner._is_serialized_origin(origin):
            continue
        if method == "OPTIONS" and _single(request_headers, "access-control-request-method"):
            preflight += 1
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"} or allowed != origin:
            continue
        credentials = _single(response_headers, "access-control-allow-credentials") == "true"
        vary = _single(response_headers, "vary") or ""
        varies = "origin" in {token.strip().lower() for token in vary.split(",")} or vary == "*"
        cors.setdefault((url, method), set()).add((origin, str(credentials), varies))

    findings = [
        replace(item, scanner_key="html", description="Observed in the supplied browser DOM snapshot.")
        for item in DocumentSecurityScanner().scan_html(html, target)
    ]
    parser = DocumentParser()
    truncated = False
    try:
        parser.feed(html)
        parser.close()
    except _DeclarationLimit:
        truncated = True
    base = _resolve(target, parser.base or "") or target
    if statuses:
        counts = ", ".join(f"{code}={n}" for code, n in sorted(statuses.items()))
        findings.append(
            Finding(
                module="Browser capture",
                title="Captured HTTP status inventory",
                severity=Severity.INFO,
                status=Status.OBSERVED,
                scanner_key="browser-capture",
                description="Valid status and origin metadata in the selected HAR entries.",
                evidence=f"Origins: {len(origins)}. HTTP counts: {counts}.",
                recommendation="Review response coverage in the original capture.",
                target=target,
                check_id="HAR-001",
            )
        )
    checked = unknown = 0
    digest_cache: dict[tuple[str, str], set[bytes | None]] = {}
    for resource in parser.resources:
        if resource.tag not in {"script", "link"} or not resource.integrity.strip():
            continue
        url = _url(_resolve(base, resource.source))
        digests = integrity_digests(resource.integrity)
        if not url or not digests:
            continue
        algorithm = max(digests, key=SIZES.__getitem__)
        expected = [digest for digest in digests[algorithm] if len(digest) == SIZES[algorithm]]
        if not expected:
            continue
        # Every matching successful GET must have identical unambiguous captured bytes.
        cache_key = (url, algorithm)
        if cache_key not in digest_cache:
            actual = set()
            for response in responses.get(url, []):
                body = _body(response)
                actual.add(None if body is None else new(algorithm, body).digest())
            digest_cache[cache_key] = actual
        actual = digest_cache[cache_key]
        if len(actual) != 1 or None in actual:
            unknown += 1
            status, severity, evidence = (
                Status.SKIPPED,
                Severity.INFO,
                "Exact captured response bytes unavailable or ambiguous.",
            )
        else:
            checked += 1
            digest = next(iter(actual))
            assert digest is not None
            matched = any(compare_digest(digest, value) for value in expected)
            status, severity = (Status.PASS, Severity.INFO) if matched else (Status.WARNING, Severity.LOW)
            evidence = (
                "Captured response bytes match the declared digest."
                if matched
                else "Captured response bytes differ from the declared digest."
            )
        findings.append(
            Finding(
                module="HTML Security",
                title="Captured resource integrity",
                severity=severity,
                status=status,
                description="Compared supplied HAR response bytes with the supplied DOM integrity declaration; not proof of browser execution.",
                evidence=f"{algorithm}: {evidence}",
                recommendation="Review the deployed resource and its integrity metadata.",
                check_id="HTML-010",
                target=target,
                confidence=Confidence.MEDIUM,
                scanner_key="html",
                subject=sha256(f"{resource.tag}\0{url}".encode()).hexdigest(),
                reference="https://www.w3.org/TR/sri-2/",
            )
        )
    for (url, method), observations in cors.items():
        origins = {origin for origin, _, _ in observations}
        credentialed = {origin for origin, credential, _ in observations if credential == "True"}
        without_vary = {origin for origin, _, varies in observations if not varies}
        if len(origins) < 2:
            continue
        findings.append(
            Finding(
                module="Response Policy",
                title="Captured origin-dependent CORS policy",
                severity=Severity.INFO,
                status=Status.OBSERVED,
                description="The supplied capture records distinct request origins explicitly allowed by the same URL and method. Authorization and browser access were not verified.",
                evidence=f"{len(origins)} distinct origins; {len(credentialed)} with credentials advertised; {len(without_vary)} without captured Vary: Origin or *.",
                recommendation="Review the intended explicit origin allowlist and cache variation.",
                check_id="POL-005",
                target=target,
                confidence=Confidence.MEDIUM,
                scanner_key="response-policy",
                subject=sha256(f"{method}\0{url}".encode()).hexdigest(),
                reference=CORS_REFERENCE,
            )
        )
    if preflight:
        findings.append(
            Finding(
                module="Response Policy",
                title="Captured CORS preflight responses",
                severity=Severity.INFO,
                status=Status.OBSERVED,
                description="Observed supplied OPTIONS response metadata, not a full preflight validation.",
                evidence=f"{preflight} successful preflight response record(s).",
                recommendation="Review the intended origin, method and header permissions.",
                check_id="POL-006",
                target=target,
                confidence=Confidence.MEDIUM,
                scanner_key="response-policy",
                reference=CORS_REFERENCE,
            )
        )
    return ScanReport(
        target=target,
        final_url=None,
        http_status=None,
        started_at=datetime.now(timezone.utc).isoformat(),
        duration_seconds=None,
        modules=["html", "response-policy"],
        findings=deduplicate_findings(findings),
        errors=[],
        limitations=[
            "Offline supplied DOM and HAR; no browser or network execution by WebScan.",
            f"SRI exact base64 responses compared: {checked}; unavailable or ambiguous: {unknown}.",
            "HAR records may be incomplete or fabricated; no browser enforcement, resource association or request authorization is proven.",
            "No header/TLS or cross-origin requests were generated.",
        ],
        module_coverage={
            "html": "PARTIAL - Offline capture; omitted or ambiguous evidence"
            if truncated or unknown
            else "PARTIAL - Supplied DOM and captured bytes only",
            "response-policy": "PARTIAL - Supplied HAR observations only",
        },
        dataset_complete=False,
        source="offline:browser-capture",
    )
