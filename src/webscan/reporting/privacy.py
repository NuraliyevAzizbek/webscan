"""Minimize common credentials in user-facing reports and history."""

import re
from dataclasses import replace
from urllib.parse import unquote_plus

from webscan.core.models import ScanReport

SENSITIVE = re.compile(
    r"token|signature|auth|password|passwd|secret|api.?key|session|credential|csrf|^key$|^code$|^sig$|^sid$",
    re.I,
)
HEADER = re.compile(
    r"(?im)\b((?:set-cookie|cookie|authorization|proxy-authorization|x-api-key)\s*:\s*)[^\r\n]+"
)
PAIR = re.compile(
    r"(?i)\b([\w.-]*(?:token|password|passwd|secret|api[-_]?key|signature|credential)\s*=\s*)"
    r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s&;,]+)"""
)
QUOTED = re.compile(
    r"""(?i)(["'](?:[\w.-]*(?:token|secret|password|passwd|api[-_]?key|credential)|cookie|authorization)["']\s*:\s*)"""
    r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^,}\s]+)"""
)
USERINFO = re.compile(r"(?i)(https?://)[^/\s?#@]+@")
BEARER = re.compile(r"(?i)\b(Bearer\s+)[a-z0-9._~+/-]+=*")
QUERY = re.compile(r"([?&;])([^=&;#\s]+)=([^&#;\s]*)")


def redact(text):
    if not text:
        return text

    def mask(match):
        if SENSITIVE.search(unquote_plus(match[2])):
            return match[1] + match[2] + "=[REDACTED]"
        return match[0]

    if text.startswith(("http://", "https://")):
        text = text.partition("#")[0]
    text = USERINFO.sub(r"\1[REDACTED]@", text)
    text = QUOTED.sub(r'\1"[REDACTED]"', text)
    text = BEARER.sub(r"\1[REDACTED]", text)
    text = HEADER.sub(r"\1[REDACTED]", text)
    text = PAIR.sub(r"\1[REDACTED]", text)
    return QUERY.sub(mask, text)


def public_report(report: ScanReport) -> ScanReport:
    findings = [
        replace(
            f,
            **{
                k: redact(getattr(f, k))
                for k in (
                    "target",
                    "title",
                    "module",
                    "scanner_key",
                    "check_id",
                    "evidence",
                    "description",
                    "recommendation",
                    "reference",
                    "subject",
                )
            },
        )
        for f in report.findings
    ]
    return replace(
        report,
        target=redact(report.target),
        final_url=redact(report.final_url),
        findings=findings,
        source=redact(report.source),
        started_at=redact(report.started_at),
        modules=list(map(redact, report.modules)),
        scope=list(map(redact, report.scope)),
        module_coverage={redact(k): redact(v) for k, v in report.module_coverage.items()},
        module_seconds={redact(k): v for k, v in report.module_seconds.items()},
        errors=list(map(redact, report.errors)),
        limitations=list(map(redact, report.limitations)),
    )
