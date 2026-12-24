import base64
import hashlib
import json

import pytest
from typer.testing import CliRunner

from webscan.cli import app
from webscan.core.models import Status
from webscan.modules.browser_capture import analyze_capture

TARGET = "https://example.test/"
RESOURCE = TARGET + "library.js"
BODY = b"console.log('test');"
DIGEST = base64.b64encode(hashlib.sha384(BODY).digest()).decode()


def entry(url=RESOURCE, body=BODY, method="GET", status=200, origin=None, page=None):
    request = {"url": url, "method": method, "headers": []}
    response = {
        "status": status,
        "headers": [],
        "content": {"size": len(body), "encoding": "base64", "text": base64.b64encode(body).decode()},
    }
    if origin:
        request["headers"].append({"name": "Origin", "value": origin})
        response["headers"] = [
            {"name": "Access-Control-Allow-Origin", "value": origin},
            {"name": "Access-Control-Allow-Credentials", "value": "true"},
        ]
    if method == "OPTIONS":
        request["headers"].append({"name": "Access-Control-Request-Method", "value": "GET"})
    result = {"request": request, "response": response}
    if page is not None:
        result["pageref"] = page
    return result


def captures(tmp_path, entries):
    dom = tmp_path / "dom.html"
    dom.write_text(f'<script src="library.js" integrity="sha384-{DIGEST}"></script>')
    har = tmp_path / "network.har"
    har.write_text(json.dumps({"log": {"entries": entries}}))
    return dom, har


@pytest.mark.parametrize(
    ("entries", "expected"),
    [
        ([entry()], Status.PASS),
        ([entry(body=b"different")], Status.WARNING),
        ([entry(), entry(body=b"different")], Status.SKIPPED),
        ([entry(status=206)], Status.SKIPPED),
        ([], Status.SKIPPED),
    ],
)
def test_exact_captured_bytes(tmp_path, entries, expected):
    dom, har = captures(tmp_path, entries)
    result = analyze_capture(dom, har, TARGET)
    finding = next(f for f in result.findings if f.check_id == "HTML-010")
    assert finding.status == expected
    assert result.dataset_complete is False
    assert "library.js" not in finding.evidence


def test_captured_cors_and_cli(tmp_path):
    entries = [
        entry(),
        entry(TARGET + "api", origin="https://source1.test"),
        entry(TARGET + "api", origin="https://source2.test"),
        entry(TARGET + "api", origin="https://source1.test", method="OPTIONS"),
    ]
    dom, har = captures(tmp_path, entries)
    response = CliRunner().invoke(
        app, ["inspect-browser", str(dom), str(har), "--origin", TARGET, "--format", "json"]
    )
    assert response.exit_code == 0, response.output
    report = json.loads(response.output)
    assert {"HTML-010", "POL-005", "POL-006"} <= {f["check_id"] for f in report["findings"]}
    assert "source1.test" not in response.output
    assert "source2.test" not in response.output


def test_har_page_selection_and_malformed_values(tmp_path):
    dom, har = captures(tmp_path, [entry(page="one"), entry(page="two")])
    with pytest.raises(ValueError, match="page"):
        analyze_capture(dom, har, TARGET)
    assert analyze_capture(dom, har, TARGET, "one").findings
    dom, har = captures(tmp_path, [entry(page=[])])
    with pytest.raises(ValueError, match="page"):
        analyze_capture(dom, har, TARGET)
    malformed = entry()
    malformed["request"]["method"] = []
    dom, har = captures(tmp_path, [malformed])
    result = analyze_capture(dom, har, TARGET)
    assert any(f.status == Status.SKIPPED for f in result.findings if f.check_id == "HTML-010")
