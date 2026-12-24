"""Verify URL-based CLI selection and the boundaries of additional evidence."""
import json
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from requests import Response
from typer.testing import CliRunner

from webscan.cli import app
from webscan.core.models import Status
from webscan.integrations import url_assessment as assessment

runner = CliRunner()
URL = 'https://example.test/path'


def response():
    value = Response()
    value.url = URL
    value.status_code = 200
    value.elapsed = timedelta(seconds=0.1)
    value._content = b'<html><title>Example</title></html>'
    value.headers['Content-Type'] = 'text/html'
    return value


def invoke_with_response(args):
    with patch('webscan.cli.HTTPClient') as http:
        client = http.return_value.__enter__.return_value
        client.get.return_value = response()
        result = runner.invoke(app, ['scan', URL, *args, '--format', 'json'])
        assert result.exit_code == 0, result.output
        client.get.assert_called_once_with(URL, follow_redirects=False)
    return json.loads(result.output)


def test_selected_short_flags_share_single_url_response():
    report = invoke_with_response(['-sh', '-ck', '-html', '-rp'])
    assert report['target'] == URL
    assert report['modules'] == ['headers', 'cookies', 'html', 'response-policy']
    assert report['module_coverage']['tls'].startswith('NOT_TESTED')
    assert all(f['recommendation'] for f in report['findings'])


def test_repeat_module_and_alias_do_not_run_twice():
    report = invoke_with_response(['-sh', '-m', 'headers'])
    assert report['modules'] == ['headers']


def test_browser_and_zap_and_nuclei_use_same_fetched_response():
    with patch.object(assessment, 'browser_findings', return_value=[]) as browser, \
         patch.object(assessment, 'zap_findings', return_value=[]) as zap, \
         patch.object(assessment, 'nuclei_findings', return_value=[]) as nuclei:
        report = invoke_with_response(['-sh', '-pw', '-z', '-nu'])
    assert report['modules'] == ['headers', 'playwright', 'zap', 'nuclei']
    for operation in (browser, zap, nuclei):
        assert operation.call_args.args[0].url == URL
    assert report['source'] == 'native:modular-url'
    assert report['dataset_complete'] is False


def test_sqlmap_import_only_does_not_fetch_url(tmp_path):
    path = tmp_path / 'results.csv'
    path.write_text('Target URL,Place,Parameter,Technique(s),Note(s)\nhttps://example.test/path,GET,id,B,\n')
    with patch('webscan.cli.HTTPClient') as http:
        result = runner.invoke(app, ['scan', URL, '-sq', str(path), '--format', 'json'])
        http.assert_not_called()
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report['modules'] == ['sqlmap report import']
    assert report['source'] == 'imported:modular-url'
    assert report['findings'][0]['scanner_key'] == 'imported:sqlmap'
    assert report['findings'][0]['status'] == 'OBSERVED'


def test_wrong_origin_import_keeps_native_findings(tmp_path):
    path = tmp_path / 'results.csv'
    path.write_text('Target URL,Place,Parameter,Technique(s),Note(s)\nhttps://different.test/path,GET,id,B,\n')
    with patch('webscan.cli.HTTPClient') as http:
        http.return_value.__enter__.return_value.get.return_value = response()
        result = runner.invoke(app, ['scan', URL, '-sh', '-sq', str(path), '--format', 'json'])
    assert result.exit_code == 1
    report = json.loads(result.output)
    assert report['findings'] and report['errors']
    assert all(f['scanner_key'] == 'headers' for f in report['findings'])
    assert report['module_coverage']['sqlmap'].startswith('ERROR')


def test_extra_tool_requires_confirmation_before_request():
    with patch('webscan.cli.HTTPClient') as http:
        result = runner.invoke(app, ['scan', URL, '-sh', '-ssl'])
    assert result.exit_code == 1
    assert 'confirm-authorized' in result.output
    http.assert_not_called()


def test_sslyze_invocation_uses_requested_endpoint(monkeypatch):
    monkeypatch.setattr(assessment, 'find_spec', lambda name: object())
    def run(command, output, timeout, **kwargs):
        assert command[-1] == 'example.test:443'
        output.write_text(json.dumps({'server_scan_results': [{
            'server_location': {'hostname': 'example.test', 'port': 443},
            'scan_status': 'COMPLETED', 'scan_result': {
                'tls_1_0_cipher_suites': {'status': 'COMPLETED', 'result': {
                    'is_tls_version_supported': True, 'accepted_cipher_suites': [{}]}}}}]}))
    monkeypatch.setattr(assessment, '_run', run)
    report = assessment.sslyze_url(URL, 10)
    assert report.source == 'native:sslyze-url'
    assert report.findings[0].status is Status.WARNING


def test_nuclei_offline_command_does_not_contain_target(monkeypatch):
    monkeypatch.setattr('shutil.which', lambda name: '/test/nuclei')
    def run(command, output, timeout, **kwargs):
        assert '-passive' in command and '-u' not in command
        assert URL not in command
        targets = Path(command[command.index('-l') + 1])
        capture = Path(targets.read_text().strip())
        output.write_text(json.dumps({'template-id': 'webscan-url-nosniff', 'host': str(capture)}))
    monkeypatch.setattr(assessment, '_run', run)
    result, = assessment.nuclei_findings(response(), 10)
    assert result.status is Status.WARNING and result.target == URL


def test_extra_failure_retains_header_results():
    with patch.object(assessment, 'sslyze_url', side_effect=ValueError('test failure')):
        with patch('webscan.cli.HTTPClient') as http:
            http.return_value.__enter__.return_value.get.return_value = response()
            result = runner.invoke(app, ['scan', URL, '-sh', '-ssl', '--confirm-authorized', '--format', 'json'])
    assert result.exit_code == 1
    report = json.loads(result.output)
    assert report['findings'] and report['module_coverage']['sslyze'].startswith('ERROR')
