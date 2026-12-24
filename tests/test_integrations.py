import json

import pytest
from typer.testing import CliRunner

from webscan.cli import app
from webscan.core.models import Confidence, Status
from webscan.integrations.nmap_xml import NmapReportError, load_nmap_report


def test_nmap_informational_inventory(tmp_path):
    source = tmp_path / "nmap.xml"
    source.write_text("""<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap">
  <host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" method="table" conf="3"/></port>
      <port protocol="udp" portid="53"><state state="open|filtered"/></port>
    </ports>
  </host>
  <runstats><finished exit="success"/></runstats>
</nmaprun>""")
    host, port = load_nmap_report(source)
    assert host.status is port.status is Status.OBSERVED
    assert port.confidence is Confidence.LOW
    result = CliRunner().invoke(app, ["nmap", str(source)])
    assert result.exit_code == 0
    assert "Inventory observations: 2" in result.output


@pytest.mark.parametrize("xml", [
    '<nmaprun scanner="nmap"/>',
    '<!DOCTYPE nmaprun [<!ENTITY note "sample">]><nmaprun scanner="nmap"/>',
    '<nmaprun scanner="nmap"><runstats><finished exit="error"/></runstats></nmaprun>',
])
def test_nmap_report_rejects_unsupported_files(tmp_path, xml):
    source = tmp_path / "nmap.xml"
    source.write_text(xml)
    with pytest.raises(NmapReportError):
        load_nmap_report(source)


def test_zap_import_normalizes_risk_and_excludes_raw_data(tmp_path):
    source = tmp_path / "zap.json"
    source.write_text(json.dumps({
        "@version": "2.16", "created": "2026-01-01T00:00:00Z",
        "site": [{"@name": "https://example.test/private?nonce=example-site-secret", "alerts": [
            {"pluginid": "10020", "name": "Frame policy", "riskcode": "2", "confidence": "3",
             "desc": "<p>Frame policy missing.</p>", "solution": "<p>Set a policy.</p>",
             "instances": [{"evidence": "example-secret", "attack": "example-raw-data"}]},
            {"pluginid": "10021", "name": "Suppressed", "riskcode": "1", "confidence": "0"},
        ]}],
    }))
    result = CliRunner().invoke(app, ["report", str(source), "--source-format", "zap", "--format", "json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["duration_seconds"] is None
    assert payload["source"] == "imported:zap"
    assert payload["target"] == "https://example.test"
    assert "example-site-secret" not in result.stdout
    finding, = payload["findings"]
    assert finding["severity"] == "MEDIUM"
    assert finding["confidence"] == "HIGH"
    assert finding["description"] == "Frame policy missing."
    assert "example-secret" not in result.stdout
    assert "example-raw-data" not in result.stdout


def test_zap_import_rejects_wrong_source(tmp_path):
    source = tmp_path / "wrong.json"
    source.write_text('{"site": []}')
    result = CliRunner().invoke(app, ["report", str(source), "--source-format", "zap"])
    assert result.exit_code == 1
    assert "Expected a ZAP Traditional JSON Report" in result.output


@pytest.mark.parametrize(("format_name", "payload", "expected_id", "severity"), [
    ("nuclei", {
        "type": "http", "template-id": "test-header", "url": "https://example.test/path?secret=hidden",
        "info": {"name": "Response header", "severity": "low"}, "request": "raw private request",
    }, "NUCLEI-test-header", "LOW"),
    ("nikto", [{
        "host": "example.test", "port": 80,
        "vulnerabilities": [{"id": "100", "msg": "Missing header", "url": "/ignored"}],
    }], "NIKTO-100", "INFO"),
    ("whatweb", [{
        "target": "https://example.test/", "plugins": {
            "PHP": {"version": ["8.0"]}, "Country": {"string": ["ignored value"]},
        },
    }, {}], "WHATWEB-PHP", "INFO"),
    ("sslyze", {
        "date_scans_started": "2026-01-01T00:00:00+00:00", "server_scan_results": [{
            "server_location": {"hostname": "example.test", "port": 443}, "scan_status": "COMPLETED",
            "scan_result": {"tls_1_0_cipher_suites": {"status": "COMPLETED", "result": {
                "is_tls_version_supported": True, "accepted_cipher_suites": [{"cipher_suite": {"name": "example"}}],
            }}},
        }],
    }, "SSLYZE-tls_1_0_cipher_suites", "MEDIUM"),
])
def test_external_report_adapters(format_name, payload, expected_id, severity, tmp_path):
    report = tmp_path / "input"
    report.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(report), "--source-format", format_name, "--format", "json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    finding, = data["findings"]
    assert finding["check_id"] == expected_id and finding["severity"] == severity
    for private in ("raw private request", "secret=hidden", "/ignored", "ignored value"):
        assert private not in result.stdout
    if format_name == "sslyze":
        assert data["module_coverage"]["example.test:443 TLS 1.1"].startswith("NOT_TESTED")


def test_nuclei_invalid_line_is_reported(tmp_path):
    source = tmp_path / "broken.jsonl"
    source.write_text('{"type":"dns"}\ninvalid', encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(source), "--source-format", "nuclei"])
    assert result.exit_code == 1
    assert "record at line 2" in result.output


def test_nmap_inventory_reuses_json_export(tmp_path):
    source = tmp_path / "report.xml"
    source.write_text(
        '<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.5"/></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>',
        encoding="utf-8",
    )
    result = CliRunner().invoke(app, ["report", str(source), "--source-format", "nmap", "--format", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["module_coverage"]["nmap"].startswith("IMPORTED")
    assert data["findings"][0]["status"] == "OBSERVED"


def test_sqlmap_csv_keeps_false_positive_context_and_excludes_raw_fields(tmp_path):
    source = tmp_path / "results.csv"
    source.write_text(
        "Target URL,Place,Parameter,Technique(s),Note(s)\n"
        "https://example.test/page?q=private,GET,q,B,false positive\n"
        "https://example.test/page?q=private,GET,data,B,private note\n"
        "https://example.test/empty,,,,\n", encoding="utf-8",
    )
    result = CliRunner().invoke(app, ["report", str(source), "--source-format", "sqlmap", "--format", "json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert len(data["findings"]) == 2
    assert all(item["status"] == "OBSERVED" and item["target"] == "https://example.test" for item in data["findings"])
    assert "false positive" in data["findings"][0]["evidence"]
    assert "private" not in result.stdout


def test_nikto_legacy_single_host_document(tmp_path):
    source = tmp_path / "legacy.json"
    source.write_text(json.dumps({
        "host": "example.test", "port": "443", "vulnerabilities": [{"id": "42", "msg": "Legacy example"}],
    }), encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(source), "--source-format", "nikto", "--format", "json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["findings"][0]["check_id"] == "NIKTO-42"


def test_nmap_bounds_xml_depth_and_element_count(monkeypatch):
    from webscan.integrations import nmap_xml

    monkeypatch.setattr(nmap_xml, "MAX_XML_DEPTH", 3)
    with pytest.raises(nmap_xml.NmapReportError, match="structure limit"):
        nmap_xml._parse_xml(b"<nmaprun><a><b><c/></b></a></nmaprun>")
    monkeypatch.setattr(nmap_xml, "MAX_XML_ELEMENTS", 3)
    with pytest.raises(nmap_xml.NmapReportError, match="structure limit"):
        nmap_xml._parse_xml(b"<nmaprun><a/><b/><c/></nmaprun>")
