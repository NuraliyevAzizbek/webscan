import json

import pytest

from webscan.core.config import load_config
from webscan.utils.url_validator import normalize_url


def test_exact_origin_allowlist(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps({
        "allowed_origins": ["https://example.test", "http://[::1]:8080/"],
        "connect_retries": 2,
        "request_interval": 0.5,
    }))
    config = load_config(path)
    config.check_target("https://example.test:443/page")
    config.check_target("http://[::1]:8080/page")
    for target in ("http://example.test", "https://example.test:444", "https://other.example.test"):
        with pytest.raises(ValueError, match="outside"):
            config.check_target(target)


@pytest.mark.parametrize("value", [
    [], {"unknown": 1}, {"connect_retries": True}, {"request_interval": -1},
    {"allowed_origins": ["https://example.test/path"]}, {"allowed_origins": "https://example.test"},
    {"timeout": float("nan")}, {"max_response_size": 0},
])
def test_bad_configuration(tmp_path, value):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        load_config(path)


@pytest.mark.parametrize("url", [
    "https://example.test:0/", "https://@example.test/", "https://example.test\\other.test/",
    "https://example.test/\x00path",
])
def test_invalid_url(url):
    with pytest.raises(ValueError):
        normalize_url(url)


def test_duplicate_allowlist_cannot_replace_restricted_scope(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"allowed_origins": ["https://allowed.test"], "allowed_origins": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate configuration field: 'allowed_origins'"):
        load_config(path)


def test_require_scope_and_equivalent_ipv6():
    from webscan.core.config import ScanConfig

    with pytest.raises(ValueError, match="nonempty"):
        ScanConfig(require_scope=True)
    config = ScanConfig(require_scope=True, allowed_origins=("https://[0:0:0:0:0:0:0:1]",))
    config.check_target("https://[::1]:443/path")
