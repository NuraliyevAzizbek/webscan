
import pytest

from requests import Response
from requests.structures import CaseInsensitiveDict

from webscan.modules.headers import SecurityHeadersScanner
from webscan.core.models import Status


def make_response(
    headers=None,
    url="https://example.com",
    status_code=200
):
    response = Response()

    response.url = url
    response.status_code = status_code

    response.headers = CaseInsensitiveDict({
        "Content-Type": "text/html"
    })

    response.headers.update(headers or {})

    return response


@pytest.fixture
def scanner():
    return SecurityHeadersScanner()


@pytest.mark.parametrize(
    "value, expected",
    [
        ("max-age=31536000; includeSubDomains", Status.PASS),
        ("max-age=0", Status.WARNING),
        ("max-age=invalid", Status.WARNING),
        ("max-age=100", Status.WARNING),
        ("max-age=10; max-age=20", Status.WARNING),
        ("", Status.MISSING)
    ]
)
def test_hsts(scanner, value, expected):

    response = make_response({
        "Strict-Transport-Security": value
    })

    assert scanner.check_hsts(response).status == expected


def test_hsts_over_http(scanner):

    response = make_response(
        url="http://example.com"
    )

    assert scanner.check_hsts(response).status == Status.SKIPPED


@pytest.mark.parametrize(
    "value, expected",
    [
        ("nosniff", Status.PASS),
        ("invalid", Status.WARNING),
        ("", Status.MISSING)
    ]
)
def test_nosniff(scanner, value, expected):

    response = make_response({
        "X-Content-Type-Options": value
    })

    assert scanner.check_nosniff(response).status == expected


def test_csp_secure_policy(scanner):

    response = make_response({
        "Content-Security-Policy": (
            "default-src 'self'; "
            "script-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'"
        )
    })

    assert scanner.check_csp(response).status == Status.PASS


def test_csp_unsafe_inline(scanner):

    response = make_response({
        "Content-Security-Policy": (
            "default-src 'self'; "
            "script-src 'unsafe-inline'; "
            "object-src 'none'; "
            "base-uri 'self'"
        )
    })

    assert scanner.check_csp(response).status == Status.WARNING


def test_csp_report_only(scanner):

    response = make_response({
        "Content-Security-Policy-Report-Only": (
            "default-src 'self'"
        )
    })

    assert scanner.check_csp(response).status == Status.MISSING


def test_clickjacking_csp(scanner):

    response = make_response({
        "Content-Security-Policy": "frame-ancestors 'none'"
    })

    result = scanner.check_clickjacking(response)

    assert result.status == Status.PASS


def test_clickjacking_invalid_xfo(scanner):

    response = make_response({
        "X-Frame-Options": "INVALID"
    })

    assert scanner.check_clickjacking(response).status == Status.WARNING


def test_referrer_policy(scanner):

    response = make_response({
        "Referrer-Policy": "unsafe-url"
    })

    assert scanner.check_referrer_policy(response).status == Status.WARNING


def test_permissions_policy(scanner):

    response = make_response({
        "Permissions-Policy": "camera=*, microphone=()"
    })

    result = scanner.check_permissions_policy(response)

    assert result.status == Status.WARNING
    assert "camera" in result.evidence


def test_json_api(scanner):

    response = make_response({
        "Content-Type": "application/json"
    })

    findings = scanner.scan(response)

    csp = next(
        finding for finding in findings
        if finding.check_id == "HDR-002"
    )

    assert csp.status == Status.SKIPPED


def test_complete_scan(scanner):

    response = make_response()

    findings = scanner.scan(response)

    assert len(findings) == 7

    assert len({
        finding.check_id
        for finding in findings
    }) == 7


def test_hsts_first_wire_field_and_ip_literal(scanner):
    from types import SimpleNamespace
    from urllib3._collections import HTTPHeaderDict

    response = make_response()
    raw = HTTPHeaderDict()
    raw.add("Strict-Transport-Security", 'max-age="31536000"; includeSubDomains')
    raw.add("Strict-Transport-Security", "max-age=0")
    response.raw = SimpleNamespace(headers=raw)
    result = scanner.check_hsts(response)
    assert result.status is Status.PASS
    assert "Only the first" in result.evidence
    response.url = "https://[::1]/"
    assert scanner.check_hsts(response).status is Status.SKIPPED


def test_hsts_very_large_age_and_optional_subdomain_policy(scanner):
    response = make_response({"Strict-Transport-Security": "max-age=" + ("9" * 4500)})
    assert scanner.check_hsts(response).status is Status.OBSERVED


def test_intersecting_csp_and_strict_dynamic_sources(scanner):
    response = make_response({"Content-Security-Policy": (
        "script-src * 'unsafe-inline' 'unsafe-eval', "
        "script-src 'nonce-YWJj' 'strict-dynamic' https:; object-src 'none'; base-uri 'none'"
    )})
    result = scanner.check_csp(response)
    assert result.status is Status.PASS
    assert "YWJj" not in result.evidence
    response.headers["Content-Security-Policy"] = (
        "object-src 'none'; base-uri 'none', "
        "script-src 'unsafe-eval'; object-src 'none'; base-uri 'none'"
    )
    assert "Dynamic script evaluation" in scanner.check_csp(response).evidence


def test_error_disclosure_counts_signatures_without_copying_trace(scanner):
    response = make_response({"Server": "Example/1.0"}, status_code=500)
    response._content = (
        b'Traceback (most recent call last):\n  File "/private/source.py", line 42, in handler\n'
    )
    findings = {item.check_id: item for item in scanner.scan(response)}
    assert findings["HDR-007"].status is Status.OBSERVED
    assert findings["HDR-008"].status is Status.WARNING
    assert "/private" not in findings["HDR-008"].evidence
    response.status_code = 200
    assert all(item.check_id != "HDR-008" for item in scanner.scan(response))


def test_csp_disjoint_broad_sources_and_empty_object_list(scanner):
    response = make_response({"Content-Security-Policy":
        "script-src data:; object-src; base-uri 'none', script-src https:; object-src; base-uri 'none'"
    })
    assert scanner.check_csp(response).status is Status.PASS


def test_debug_headers_and_json_runtime_diagnostics_omit_private_values(scanner):
    response = make_response({
        "SourceMap": "/private.map?token=one",
        "X-Debug-Token": "raw-secret-token",
        "Content-Type": "application/problem+json",
    }, status_code=500)
    response._content = b'{"stack":"TypeError: internal\\n    at handler (/private/app.js:11:2)"}'
    results = {item.check_id: item for item in scanner.scan(response)}
    assert "JavaScript" in results["HDR-008"].evidence
    assert results["HDR-009"].status is Status.OBSERVED
    assert "SourceMap" in results["HDR-009"].evidence
    assert all("/private" not in result.evidence and "raw-secret-token" not in result.evidence
               for result in results.values())


def test_cross_origin_isolation_headers_are_observations(scanner):
    response = make_response({
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": 'require-corp; report-to="fixture"',
    })
    finding = scanner.check_cross_origin_isolation(response)
    assert finding.status is Status.OBSERVED
    assert "require-corp" in finding.evidence and "fixture" not in finding.evidence
