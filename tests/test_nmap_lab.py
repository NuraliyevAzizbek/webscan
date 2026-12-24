"""Exercise the bounded local inventory command without requiring Nmap on CI."""
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from webscan.cli import app
from webscan.integrations import nmap_lab

XML = b'''<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap">
  <host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
  <ports><port protocol="tcp" portid="8766"><state state="open"/>
  <service name="amcs" method="table" conf="3"/></port>
  <extraports state="closed" count="1"/></ports></host>
  <runstats><finished exit="success"/></runstats>
</nmaprun>'''


def mock_nmap(monkeypatch, xml=XML):
    monkeypatch.setattr(nmap_lab.shutil, "which", lambda _: "/test/nmap")

    def run(args, **kwargs):
        assert args[-1] == "127.0.0.1"
        assert args[1:7] == ["-sT", "-n", "-Pn", "-p", "8765,8766", "--host-timeout"]
        assert kwargs["timeout"] <= 122
        Path(args[args.index("-oX") + 1]).write_bytes(xml)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(nmap_lab.subprocess, "run", run)


def test_lab_inventory_and_exclusive_output(tmp_path, monkeypatch):
    mock_nmap(monkeypatch)
    out = tmp_path / "lab.xml"
    args = ["nmap-lab", "--confirm-local-lab", "-o", str(out), "--port", "8766", "--port", "8765"]
    runner = CliRunner()
    result = runner.invoke(app, args, env={"COLUMNS": "160"})
    assert result.exit_code == 0, result.output
    assert out.read_bytes() == XML
    assert "NMAP-TCP-8766" in result.output
    assert "not verified" in result.output
    assert runner.invoke(app, args).exit_code == 1
    assert out.read_bytes() == XML


@pytest.mark.parametrize("xml", [
    XML.replace(b"127.0.0.1", b"192.0.2.1"),
    XML.replace(b'count="1"', b'count="0"'),
    XML.replace(b'portid="8766"', b'portid="80"'),
    XML.replace(b'exit="success"', b'exit="error"'),
])
def test_lab_rejects_unexpected_or_incomplete_xml(monkeypatch, xml):
    mock_nmap(monkeypatch, xml)
    with pytest.raises(ValueError):
        nmap_lab.inventory_lab([8765, 8766])


def test_lab_confirmation_and_ports(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Invalid input must not invoke Nmap.")

    monkeypatch.setattr(nmap_lab.subprocess, "run", forbidden)
    runner = CliRunner()
    out = tmp_path / "lab.xml"
    assert runner.invoke(app, ["nmap-lab", "-o", str(out)]).exit_code == 1
    assert runner.invoke(app, ["nmap-lab", "--confirm-local-lab", "-o", str(out),
                               "--port", "22"]).exit_code == 1
    assert not out.exists()


def test_lab_missing_nmap_and_subprocess_timeout(monkeypatch):
    monkeypatch.setattr(nmap_lab.shutil, "which", lambda _: None)
    with pytest.raises(ValueError, match="not installed"):
        nmap_lab.inventory_lab([8766])
    monkeypatch.setattr(nmap_lab.shutil, "which", lambda _: "/test/nmap")

    def fail(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(nmap_lab.subprocess, "run", fail)
    with pytest.raises(ValueError, match="timed out"):
        nmap_lab.inventory_lab([8766])


def test_no_results_terminal_reports_real_error_count():
    from io import StringIO
    from rich.console import Console
    from webscan.reporting.console_report import print_findings

    stream = StringIO()
    print_findings(Console(file=stream, width=100), [], details=True, report_errors=1)
    output = stream.getvalue()
    assert "No check results" in output
    assert "Errors: 1" in output
    assert "Security Scan Results" not in output
