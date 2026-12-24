
from unittest.mock import Mock

import pytest
import requests

from webscan.core.http_client import (
    HTTPClient,
    ResponseTooLarge
)


def mock_response(
    status=200,
    headers=None,
    chunks=None
):
    response = Mock(spec=requests.Response)

    response.status_code = status
    response.headers = headers or {}

    response.iter_content.return_value = (
        chunks if chunks is not None else [b"Hello"]
    )

    return response


def test_http_get():

    with HTTPClient() as client:

        response = mock_response()

        client.session.request = Mock(
            return_value=response
        )

        result = client.get("https://example.com")

        assert result._content == b"Hello"

        assert (
            client.session.request.call_args.kwargs["verify"]
            is True
        )


def test_response_size_limit():

    with HTTPClient(max_response_size=4) as client:

        client.session.request = Mock(
            return_value=mock_response(
                chunks=[b"Hello"]
            )
        )

        with pytest.raises(ResponseTooLarge):
            client.get("https://example.com")


def test_cross_origin_redirect_blocked():

    with HTTPClient() as client:

        client.session.request = Mock(
            return_value=mock_response(
                status=302,
                headers={
                    "Location": "https://another.example/"
                }
            )
        )

        client.get(
            "https://example.com",
            follow_redirects=True
        )

        assert client.session.request.call_count == 1


def test_same_origin_redirect():

    with HTTPClient() as client:

        client.session.request = Mock(
            side_effect=[
                mock_response(
                    status=302,
                    headers={"Location": "/home"}
                ),
                mock_response()
            ]
        )

        response = client.get(
            "https://example.com",
            follow_redirects=True
        )

        assert client.session.request.call_count == 2
        assert len(response.history) == 1


def test_timeout():

    with HTTPClient() as client:

        client.session.request = Mock(
            side_effect=requests.Timeout()
        )

        with pytest.raises(requests.Timeout):
            client.get("https://example.com")


def test_connection_timeout_retries_only_before_response(monkeypatch):
    delay = Mock()
    monkeypatch.setattr("webscan.core.http_client.sleep", delay)
    with HTTPClient(connect_retries=1) as client:
        client.session.request = Mock(side_effect=[
            requests.exceptions.ConnectTimeout(), mock_response(),
        ])
        assert client.get("https://example.test")._content == b"Hello"
        assert client.session.request.call_count == 2
        delay.assert_called_once_with(0.25)


def test_rate_limit_between_requests(monkeypatch):
    delay = Mock()
    monkeypatch.setattr("webscan.core.http_client.sleep", delay)
    monkeypatch.setattr("webscan.core.http_client.monotonic", Mock(side_effect=[10.0, 10.25, 11.0]))
    with HTTPClient(request_interval=1.0) as client:
        client.session.request = Mock(side_effect=[mock_response(), mock_response()])
        client.get("https://example.test")
        client.get("https://example.test")
        delay.assert_called_once_with(0.75)


def test_client_does_not_load_implicit_netrc_credentials(monkeypatch, tmp_path):
    from requests import Request

    netrc = tmp_path / "fixture.netrc"
    netrc.write_text("machine example.test login fixture password synthetic-password\n", encoding="utf-8")
    monkeypatch.setenv("NETRC", str(netrc))
    with HTTPClient() as client:
        prepared = client.session.prepare_request(Request("GET", "https://example.test/resource"))
        assert "Authorization" not in prepared.headers


def test_cooperative_deadline_closes_late_response(monkeypatch):
    from webscan.core.http_client import DeadlineExceeded

    reply = Mock()
    reply.headers = {}
    reply.status_code = 200
    reply.iter_content.return_value = iter((b"first", b"second"))
    times = iter((0.0, 0.0, 0.0, 0.1, 1.1))
    monkeypatch.setattr("webscan.core.http_client.monotonic", lambda: next(times))
    with HTTPClient(deadline_at=1.0) as client:
        monkeypatch.setattr(client.session, "request", Mock(return_value=reply))
        with pytest.raises(DeadlineExceeded):
            client.get("https://example.test/")
    reply.close.assert_called_once()
