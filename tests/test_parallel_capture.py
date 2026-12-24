"""Regression tests for bounded captured-response concurrency and correlation."""
import json
from datetime import timedelta
from threading import Barrier
from unittest.mock import patch

import pytest
from requests import Response
from typer.testing import CliRunner

from webscan.cli import app
from webscan.core.config import ScanConfig
from webscan.core.models import Finding, Severity, Status
from webscan.core.scanner import run_scan
from webscan.integrations import url_assessment as assessment
from webscan.utils.url_validator import normalize_url

URL = 'https://example.test/page'
ORIGIN = 'https://example.test'


def captured():
    response = Response()
    response.url = URL
    response.status_code = 200
    response.elapsed = timedelta(seconds=0.1)
    response._content = b'<html><title>Test</title></html>'
    response.headers['Content-Type'] = 'text/html'
    return response


def finding(name, status=Status.OBSERVED):
    return Finding(name, name, Severity.INFO, status, 'Description', 'Evidence', 'Recommendation', target=URL)


def test_parallel_analysis_overlaps_without_extra_http_requests():
    barrier = Barrier(2, timeout=5)
    response = captured()
    def analyze(name):
        def operation(value):
            assert value is response
            barrier.wait()
            return [finding(name)]
        return operation
    with patch('webscan.cli.HTTPClient') as client_factory:
        client = client_factory.return_value.__enter__.return_value
        client.get.return_value = response
        report, _ = run_scan(URL, ScanConfig(), {'one': analyze('one'), 'two': analyze('two')},
                             None, client_factory=client_factory, parallel=True)
        client.get.assert_called_once_with(URL, follow_redirects=False)
    assert not report.errors
    assert report.modules == ['one', 'two']
    assert [x.scanner_key for x in report.findings] == ['one', 'two']


def test_parallel_failure_retains_independent_evidence():
    def broken(value):
        raise ValueError('failed')
    with patch('webscan.cli.HTTPClient') as client_factory:
        client_factory.return_value.__enter__.return_value.get.return_value = captured()
        report, _ = run_scan(URL, ScanConfig(), {'bad': broken, 'good': lambda r: [finding('good')]},
                             None, client_factory=client_factory, parallel=True)
    assert report.module_coverage['bad'].startswith('ERROR')
    assert report.errors and [x.scanner_key for x in report.findings] == ['good']


def test_parallel_deadline_combination_is_rejected_before_network():
    with patch('webscan.cli.HTTPClient') as client:
        result = CliRunner().invoke(app, ['scan', URL, '-sh', '--parallel', '--deadline', '5'])
        assert result.exit_code == 1 and '--parallel cannot' in result.output
        client.assert_not_called()


@pytest.mark.parametrize('value', ['[https://example.test](https://example.test)', 'https://example.test:', 'https://[::1]:/'])
def test_malformed_url_is_rejected(value):
    with pytest.raises(ValueError):
        normalize_url(value)


def test_valid_ipv6_and_port_not_rejected():
    assert normalize_url('http://[::1]:8080/path') == 'http://[::1]:8080/path'
    assert normalize_url('https://example.test:443/path') == 'https://example.test:443/path'


def zap_alert(target=ORIGIN):
    return Finding('ZAP', 'Content Security Policy (CSP) Header Not Set', Severity.MEDIUM,
                   Status.WARNING, 'ZAP passive description', 'ZAP reported 1 listed instances.',
                   'Set a CSP header.', check_id='ZAP-10038-1', target=target,
                   reference='https://example.test/zap', scanner_key='zap')


@pytest.mark.parametrize('target,expected_count', [(ORIGIN, 1), ('https://another.test', 2)])
def test_csp_correlation_keeps_rule_and_evidence_only_for_matching_capture(target, expected_count):
    with patch('webscan.cli.HTTPClient') as http, patch.object(assessment, 'zap_findings', return_value=[zap_alert(target)]):
        client = http.return_value.__enter__.return_value
        client.get.return_value = captured()
        result = CliRunner().invoke(app, ['scan', URL, '-sh', '-z', '--parallel', '--format', 'json'])
        client.get.assert_called_once_with(URL, follow_redirects=False)
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    csp = [f for f in report['findings'] if f['check_id'] in {'HDR-002', 'ZAP-10038-1'}]
    assert len(csp) == expected_count
    if expected_count == 1:
        assert csp[0]['check_id'] == 'HDR-002'
        assert 'ZAP-10038-1' in csp[0]['evidence']
        assert 'ZAP reported 1 listed instances.' in csp[0]['evidence']
        assert 'ZAP passive description' in csp[0]['description']
        assert 'https://example.test/zap' in csp[0]['reference']
        assert report['module_coverage']['zap'].startswith('PARTIAL')
