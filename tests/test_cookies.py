from types import SimpleNamespace

import pytest

from requests import Response
from urllib3._collections import HTTPHeaderDict

from webscan.modules.cookies import CookieSecurityScanner
from webscan.core.models import Status


def make_response(cookies=None, url="https://example.com"):
    response = Response()
    response.url = url
    response.status_code = 200

    headers = HTTPHeaderDict()

    for cookie in cookies or []:
        headers.add("Set-Cookie", cookie)

    response.raw = SimpleNamespace(headers=headers)

    return response


@pytest.fixture
def scanner():
    return CookieSecurityScanner()


def find_check(findings, check_id):
    return next(
        finding for finding in findings
        if finding.check_id == check_id
    )


def test_no_cookies(scanner):
    findings = scanner.scan(make_response())

    assert len(findings) == 1
    assert findings[0].status == Status.SKIPPED


def test_secure_cookie(scanner):
    response = make_response([
        "sessionid=secret; Secure; HttpOnly; "
        "SameSite=Lax; Path=/"
    ])

    findings = scanner.scan(response)

    assert all(
        finding.status == Status.PASS
        for finding in findings
    )


@pytest.mark.parametrize(
    "cookie, check_id, expected",
    [
        (
            "sessionid=abc; HttpOnly",
            "CK-001-1",
            Status.MISSING
        ),
        (
            "sessionid=abc; Secure",
            "CK-002-1",
            Status.MISSING
        ),
        (
            "sessionid=abc; SameSite=None",
            "CK-003-1",
            Status.WARNING
        ),
        (
            "sessionid=abc; SameSite=Invalid",
            "CK-003-1",
            Status.WARNING
        ),
        (
            "sessionid=abc; Secure",
            "CK-003-1",
            Status.MISSING
        ),
        (
            "sessionid=abc; Domain=example.com",
            "CK-004-1",
            Status.WARNING
        ),
        (
            "__Host-session=abc; Secure; Path=/",
            "CK-006-1",
            Status.PASS
        ),
        (
            "__Host-session=abc; Secure; "
            "Domain=example.com; Path=/",
            "CK-006-1",
            Status.WARNING
        ),
        (
            "__Secure-session=abc",
            "CK-006-1",
            Status.WARNING
        ),
        (
            "theme=dark",
            "CK-002-1",
            Status.SKIPPED
        )
    ]
)
def test_cookie_attributes(
    scanner, cookie, check_id, expected
):
    findings = scanner.scan(
        make_response([cookie])
    )

    result = find_check(findings, check_id)

    assert result.status == expected


def test_multiple_cookies(scanner):
    response = make_response([
        "sessionid=abc; Secure; HttpOnly",
        "theme=dark; SameSite=Lax"
    ])

    findings = scanner.scan(response)

    assert find_check(
        findings, "CK-001-1"
    ).status == Status.PASS

    assert find_check(
        findings, "CK-001-2"
    ).status == Status.MISSING


def test_expires_with_comma(scanner):
    response = make_response([
        "sessionid=abc; "
        "Expires=Wed, 21 Oct 2030 07:28:00 GMT; "
        "Secure; HttpOnly"
    ])

    findings = scanner.scan(response)

    assert find_check(
        findings, "CK-001-1"
    ).status == Status.PASS


def test_cookie_value_redacted(scanner):
    secret = "SUPER_SECRET_TOKEN_12345"

    response = make_response([
        f"sessionid={secret}; Secure"
    ])

    findings = scanner.scan(response)

    for finding in findings:
        assert secret not in str(finding.to_dict())


def test_http_transport(scanner):
    response = make_response(
        ["sessionid=abc"],
        url="http://example.com"
    )

    findings = scanner.scan(response)

    assert find_check(
        findings, "CK-007-1"
    ).status == Status.WARNING


def test_malformed_cookie(scanner):
    findings = scanner.scan(
        make_response(["invalid-cookie"])
    )

    assert findings[0].status == Status.ERROR


def test_original_headers_unavailable(scanner):
    response = Response()
    response.url = "https://example.com"
    response.headers["Set-Cookie"] = "sessionid=abc"

    findings = scanner.scan(response)

    assert findings[0].status == Status.ERROR

def test_cookie_removal_and_max_age_precedence(scanner):
    response = make_response([
        "sessionid=gone; Max-Age=0",
        "sessionid=active; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ])
    results = scanner.scan(response)
    assert find_check(results, "CK-009-1").status is Status.SKIPPED
    assert find_check(results, "CK-001-2").status is Status.MISSING
    assert len([item for item in results if item.check_id.endswith("-1")]) == 1


def test_cookie_partitioned_and_extended_prefix(scanner):
    response = make_response(["__Host-Http-session=value; Partitioned; Path=/; Domain=unrelated.test"])
    results = scanner.scan(response)
    assert "does not match" in find_check(results, "CK-004-1").evidence
    assert "HttpOnly" in find_check(results, "CK-006-1").evidence
    assert find_check(results, "CK-008-1").status is Status.WARNING
    assert all("=value" not in item.evidence for item in results)
