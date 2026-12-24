"""Analyze security policies visible in a single HTTP response."""

import re
from urllib.parse import urlsplit

from requests import Response
from requests.utils import parse_list_header

from webscan.core.models import Confidence, Finding, Severity, Status
from webscan.utils.url_validator import http_origin, normalize_url

CORS_REFERENCE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS"
CACHE_REFERENCE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control"


class ResponsePolicyScanner:
    def scan(self, response: Response) -> list[Finding]:
        findings = []
        allow_origin = response.headers.get("Access-Control-Allow-Origin")
        credentials = response.headers.get("Access-Control-Allow-Credentials", "").strip() == "true"
        origin = allow_origin.strip() if allow_origin is not None else ""
        explicit_origin = self._is_serialized_origin(origin)
        if allow_origin is not None:
            status, severity = Status.OBSERVED, Severity.INFO
            if origin == "null" and credentials:
                description = "This response advertises credentialed CORS for an opaque origin."
                status, severity = Status.WARNING, Severity.LOW
            elif origin == "*":
                description = (
                    "Browsers reject credentialed CORS with a wildcard allow-origin."
                    if credentials else "The observed policy permits non-credentialed cross-origin reads."
                )
            elif origin == "null":
                description = "The observed policy permits non-credentialed reads for an opaque origin."
            elif explicit_origin:
                description = "The response declares one explicit origin. Its variation across requests is unknown."
            else:
                description = "The observed value does not represent one serialized HTTP(S) origin, null or a wildcard."
            evidence_origin = origin if origin in {"*", "null"} or explicit_origin else "invalid or unsupported"
            findings.append(Finding(
                module="Response Policy", title="Cross-origin response policy",
                severity=severity, status=status, description=description,
                evidence=f"Allow-Origin={evidence_origin}; Allow-Credentials={str(credentials).lower()}",
                recommendation="Use explicit trusted origins where required and review credential use.",
                check_id="POL-001", target=response.url, reference=CORS_REFERENCE,
                confidence=Confidence.HIGH,
            ))

        cache_control = response.headers.get("Cache-Control", "")
        directives: dict[str, list[str | None]] = {}
        for item in parse_list_header(cache_control):
            key, separator, value = item.partition("=")
            directives.setdefault(key.strip().lower(), []).append(value.strip() if separator else None)
        vary = {value.strip().lower() for value in response.headers.get("Vary", "").split(",")}
        for directive in ("max-age", "s-maxage"):
            values = directives.get(directive, [])
            if 200 <= response.status_code < 300 and values and (len(values) > 1 or not re.fullmatch(r'[0-9]+|"[0-9]+"', values[0] or "")):
                findings.append(Finding(
                    module="Response Policy", title="Ambiguous cache freshness", severity=Severity.INFO,
                    status=Status.OBSERVED, check_id="POL-005", subject=directive, target=response.url,
                    description="The effective cache lifetime was not tested.",
                    evidence=f"{directive}: repeated or non-numeric freshness directive.",
                    recommendation="Use one non-negative delta in seconds.", reference=CACHE_REFERENCE,
                ))
        if (200 <= response.status_code < 300 and None in directives.get("public", [])
                and any(value for value in directives.get("private", []))
                and None not in directives["private"] and "no-store" not in directives):
            findings.append(Finding(
                module="Response Policy", title="Mixed cache scope declarations", severity=Severity.INFO,
                status=Status.OBSERVED, check_id="POL-006", target=response.url,
                description="Field-specific private directives can limit the scope of this combination.",
                evidence="Both public and private directives occur. Shared storage was not verified.",
                recommendation="Check intended shared-cache scope.", reference=CACHE_REFERENCE,
            ))
        shared_age = directives.get("s-maxage", [])
        fresh_shared = len(shared_age) == 1 and bool(
            re.fullmatch(r"[0-9]+", shared_age[0] or "") and shared_age[0].strip("0")
        )
        shareable = (None in directives.get("public", []) or fresh_shared) and not (
            directives.keys() & {"private", "no-store"} or "*" in vary
        )
        if "Set-Cookie" in response.headers and shareable:
            findings.append(Finding(
                module="Response Policy", title="Public caching on a cookie-setting response",
                severity=Severity.LOW, status=Status.WARNING,
                description="A cookie-setting response explicitly permits shared caching. Review whether its content is user-specific.",
                evidence="An explicit shared-cache directive and Set-Cookie are present.",
                recommendation="Use private or no-store on user-specific responses.",
                check_id="POL-002", target=response.url, reference=CACHE_REFERENCE,
                confidence=Confidence.MEDIUM,
            ))
        if (
            explicit_origin and shareable
            and "origin" not in vary
        ):
            findings.append(Finding(
                module="Response Policy", title="Origin variance absent from a shared-cache response",
                severity=Severity.INFO, status=Status.OBSERVED,
                description="If the explicit allowed origin changes with the request, cache entries should vary by Origin.",
                evidence="Explicit allow-origin and shared-cache directives present. Vary lacks Origin.",
                recommendation="Verify the policy across origins in an authorized environment and add Vary: Origin if it varies.",
                check_id="POL-003", target=response.url, reference=CORS_REFERENCE,
                confidence=Confidence.MEDIUM,
            ))
        if (
            response.status_code == 401 and urlsplit(response.url).scheme == "http"
            and any(re.match(r"Basic(?:[ \t]|$)", challenge, re.IGNORECASE)
                    for challenge in parse_list_header(response.headers.get("WWW-Authenticate", "")))
        ):
            findings.append(Finding(
                module="Response Policy", title="Basic authentication advertised over HTTP",
                severity=Severity.MEDIUM, status=Status.WARNING,
                description="The observed HTTP response advertised Basic authentication on a plaintext connection.",
                evidence="HTTP 401 with a Basic authentication challenge.",
                recommendation="Require HTTPS before offering Basic authentication.",
                check_id="POL-004", target=response.url, reference="https://www.rfc-editor.org/rfc/rfc7617.html",
            ))
        return findings


    @staticmethod
    def _is_serialized_origin(value: str) -> bool:
        if not value.isascii() or not value.startswith(("http://", "https://")):
            return False
        try:
            normalized = normalize_url(value)
            scheme, host, port = http_origin(normalized)
        except ValueError:
            return False
        if host and ":" in host:
            host = f"[{host}]"
        default_port = 443 if scheme == "https" else 80
        authority = host if port == default_port else f"{host}:{port}"
        return value == f"{scheme}://{authority}"
