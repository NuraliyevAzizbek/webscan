from requests import Response

from webscan.core.models import Confidence, Severity, Status
from webscan.modules.document import DocumentSecurityScanner
from webscan.modules.response_policy import ResponsePolicyScanner


def response_with(body="", **headers):
    response = Response()
    response.url = "https://example.test/account"
    response.status_code = 200
    response.headers.update(headers)
    response._content = body.encode("utf-8")
    return response


def test_document_resources_forms_and_integrity():
    digest = "A" * 64
    response = response_with(
        f"""<base href="https://assets.example.test/">
        <script src="bundle.js"></script>
        <link rel="stylesheet" href="//cdn.example.test/main.css" integrity="sha384-{digest}" crossorigin>
        <img src="http://cdn.example.test/image.png?temporary-secret=value">
        <form action="http://example.test/submit"><input type="password" name="password"></form>
        <template><script src="http://ignored.example.test/never.js"></script></template>""",
        **{"Content-Type": "text/html; charset=utf-8"},
    )
    findings = DocumentSecurityScanner().scan(response)
    assert [item.check_id for item in findings] == [
        "HTML-002", "HTML-003", "HTML-002", "HTML-001", "HTML-004", "HTML-005",
    ]
    assert "https://assets.example.test" in findings[0].evidence
    assert all("temporary-secret" not in item.evidence for item in findings)
    assert findings[0].status is Status.OBSERVED
    assert findings[-1].severity is Severity.MEDIUM


def test_non_html_and_forms_without_password():
    scanner = DocumentSecurityScanner()
    skipped, = scanner.scan(response_with("<script src='http://cdn.example.test/a.js'>"))
    assert skipped.status is Status.SKIPPED
    assert scanner.scan(response_with(
        '<form><input type="password" disabled><input type="search"></form>',
        **{"Content-Type": "text/html"},
    )) == []


def test_cors_and_public_cache_observations():
    response = response_with(**{
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
        "Cache-Control": "public, max-age=60",
        "Set-Cookie": "session=private-cookie",
    })
    cors, caching = ResponsePolicyScanner().scan(response)
    assert cors.status is Status.OBSERVED
    assert cors.severity is Severity.INFO
    assert caching.status is Status.WARNING
    assert caching.confidence is Confidence.MEDIUM
    assert "private-cookie" not in caching.evidence
    response.headers["Cache-Control"] = 'private, public'
    response.headers["Access-Control-Allow-Origin"] = "null"
    result, = ResponsePolicyScanner().scan(response)
    assert result.status is Status.WARNING


def test_document_submitter_override_and_integrity_cors():
    digest = "A" * 64
    response = response_with(
        f"""<meta name="generator" content="DemoCMS 1.0">
        <script src="https://cdn.example.test/classic.js" integrity="sha384-{digest}"></script>
        <script src="https://cdn.example.test/invalid.js" integrity="sha384-abc"></script>
        <script type="module" src="https://cdn.example.test/module.js" integrity="sha384-{digest}"></script>
        <img src="http://cdn.example.test/x.png">
        <form method="post"><input name="secret" type="password">
        <button formaction="http://submit.example.test/" formmethod="get">Go</button></form>""",
        **{"Content-Type": "text/html", "Content-Security-Policy": "upgrade-insecure-requests"},
    )
    findings = DocumentSecurityScanner().scan(response)
    ids = [item.check_id for item in findings]
    assert ids.count("HTML-007") == 1 and ids.count("HTML-006") == 1
    assert ids.count("HTML-004") == 1 and ids.count("HTML-005") == 1
    generator, = [item for item in findings if item.check_id == "HTML-008"]
    assert generator.status is Status.OBSERVED and "DemoCMS 1.0" in generator.evidence
    mixed, = [item for item in findings if item.check_id == "HTML-001"]
    assert mixed.status is Status.OBSERVED


def test_cors_vary_is_advisory_and_respects_origin():
    response = response_with(**{
        "Access-Control-Allow-Origin": "https://app.example.test",
        "Cache-Control": "s-maxage=300",
    })
    scanner = ResponsePolicyScanner()
    policy, vary = scanner.scan(response)
    assert policy.status is Status.OBSERVED
    assert vary.check_id == "POL-003"
    assert vary.status is Status.OBSERVED and "If" in vary.description
    response.headers["Vary"] = "Accept-Encoding, Origin"
    assert [item.check_id for item in scanner.scan(response)] == ["POL-001"]
    response.headers["Access-Control-Allow-Origin"] = "https://app.example.test, https://other.example.test"
    assert "invalid or unsupported" in scanner.scan(response)[0].evidence


def test_cache_invalid_delta_and_plaintext_basic():
    response = response_with(**{
        "Cache-Control": 's-maxage=nope, extension="test, public"',
        "Set-Cookie": "sid=private",
        "WWW-Authenticate": 'Digest realm="other, challenge", Basic realm="do not copy"',
    })
    response.url = "http://example.test/account"
    response.status_code = 401
    result, = ResponsePolicyScanner().scan(response)
    assert result.check_id == "POL-004"
    assert "do not copy" not in result.evidence
    response.url = "https://example.test/account"
    assert ResponsePolicyScanner().scan(response) == []


def test_large_html_records_partial_coverage(monkeypatch):
    monkeypatch.setattr("webscan.modules.document.MAX_DECLARATIONS", 2)
    response = response_with(
        '<img src="/a"><img src="/b"><script src="https://later.example.test/a.js"></script>',
        **{"Content-Type": "text/html"},
    )
    result, = DocumentSecurityScanner().scan(response)
    assert result.check_id == "HTML-009" and result.status is Status.SKIPPED


def test_html_flags_declared_poster_track_and_object_without_loading_them():
    html = ('<video poster="http://example.test/poster" src="https://example.test/movie">'
            '<track src="http://example.test/subtitles"></video><object data="http://example.test/embed"></object>')
    results = DocumentSecurityScanner().scan_html(html, "https://example.test/")
    assert {item.evidence.split(">", 1)[0].split("<", 1)[1] for item in results if item.check_id == "HTML-001"} == {
        "video poster", "track", "object",
    }
