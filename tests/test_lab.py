import pytest

from webscan.core.lab import DirectLabHTTPClient, lab_origin


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8765/",
        "http://127.0.0.2:8765/",
        "http://127.0.0.1:8766/",
        "http://127.0.0.1:8765/extra",
        "http://127.0.0.1:8765/?x=1",
        "http://127.0.0.1:8765/#fragment",
        "http://127.0.0.1:12345/",
    ],
)
def test_lab_rejects_outside_fixed_roots(url):
    with pytest.raises(ValueError):
        lab_origin(url)


def test_direct_client_no_proxy_redirect(monkeypatch):
    from requests import Response

    from webscan.core.http_client import HTTPClient

    calls = []

    def fake_get(self, url, follow_redirects=False):
        calls.append((url, follow_redirects))
        return Response()

    monkeypatch.setattr(HTTPClient, "get", fake_get)
    with DirectLabHTTPClient() as client:
        assert client.session.trust_env is False
        client.get("http://127.0.0.1:8765/", follow_redirects=True)
        assert calls == [("http://127.0.0.1:8765", False)]
        with pytest.raises(ValueError):
            client.get("http://example.test:8765/")
    with pytest.raises(ValueError):
        lab_origin("http://127.0.0.1:8765", dashboard_port=8765)
