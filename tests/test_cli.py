from datetime import timedelta
from importlib.metadata import version
from unittest.mock import patch

from requests import Response
from typer.testing import CliRunner

from webscan.cli import app
from webscan.core.http_client import HTTPClient


runner = CliRunner()


def test_scan_calls_each_module_once():

    response = Response()

    response.url = "https://example.com/"
    response.status_code = 200
    response.elapsed = timedelta(seconds=0.1)
    response._content = b"<html>Test</html>"

    response.headers["Content-Type"] = "text/html"

    with (
        patch(
            "webscan.cli.HTTPClient"
        ) as http_client,

        patch(
            "webscan.cli.SecurityHeadersScanner"
        ) as headers_scanner,

        patch(
            "webscan.cli.CookieSecurityScanner"
        ) as cookies_scanner,

        patch(
            "webscan.cli.TLSSecurityScanner"
        ) as tls_scanner,

        patch(
            "webscan.cli.print_findings"
        ) as report
    ):

        client = http_client.return_value
        client = client.__enter__.return_value

        client.get.return_value = response

        headers_scanner.return_value.scan.return_value = []
        cookies_scanner.return_value.scan.return_value = []
        tls_scanner.return_value.scan.return_value = []

        result = runner.invoke(
            app,
            ["scan", "https://example.com"]
        )

        assert result.exit_code == 0, result.output

        client.get.assert_called_once()

        headers_scanner.return_value.scan.assert_called_once_with(
            response
        )

        cookies_scanner.return_value.scan.assert_called_once_with(
            response
        )

        tls_scanner.return_value.scan.assert_called_once_with(
            response.url
        )

        report.assert_called_once()

        assert "Scan completed." in result.output


def test_invalid_url():

    result = runner.invoke(
        app,
        ["scan", "ftp://example.com"]
    )

    assert result.exit_code == 1
    assert "Invalid URL" in result.output


def test_version():

    result = runner.invoke(
        app,
        ["version"]
    )

    assert result.exit_code == 0
    installed_version = version("webscan")
    assert f"WebScan v{installed_version}" in result.output
    with HTTPClient() as client:
        assert client.session.headers["User-Agent"] == f"WebScan/{installed_version}"


def test_help():

    result = runner.invoke(
        app,
        ["--help"]
    )

    assert result.exit_code == 0
    assert "scan" in result.output
    assert "tls" in result.output
    assert "version" in result.output
