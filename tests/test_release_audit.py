import json
from unittest.mock import patch

import pytest

from webscan.core.discovery import sitemap_urls
from webscan.core.http_client import HTTPClient
from webscan.reporting.privacy import redact


def test_redaction_in_embedded_json_and_text():
    assert redact('password="two words" ok') == "password=[REDACTED] ok"
    value = json.dumps({"access_token": 'hidden"stillprivate', "password": "private value"})
    assert "hidden" not in redact(value) and "private" not in redact(value)
    assert "private" not in redact("see https://user:private@example.test/?%74oken=private")
    assert "private" not in redact("credentials Bearer private")
    assert redact("https://example.test/?a=1&b=2") == "https://example.test/?a=1&b=2"


def test_sitemap_limits_and_namespace():
    with pytest.raises(ValueError, match="structural"):
        sitemap_urls("<urlset>" + "<a>" * 40 + "</a>" * 40 + "</urlset>")
    with pytest.raises(ValueError):
        sitemap_urls("<!DOCTYPE urlset><urlset/>")
    assert sitemap_urls(
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://example.test/</loc></url></urlset>"
    ) == ["https://example.test/"]


def test_invalid_direct_transport_target_never_sent():
    with HTTPClient() as client, patch.object(client, "_send") as send:
        with pytest.raises(ValueError):
            client.get("https://user:password@example.test/")
        send.assert_not_called()
