"""Explicit, bounded single-page HTTP assessment for the owned loopback lab."""

from urllib.parse import urlsplit

from webscan.core.config import ScanConfig
from webscan.core.http_client import HTTPClient
from webscan.utils.url_validator import http_origin, normalize_url, normalized_origin

# No arbitrary ports, hostnames, subnets, paths, query strings or redirects.
LAB_WEB_PORTS = (8443, 8444, 8765, 8767, 8768, 8769, 8770)


def lab_origin(value: str, *, dashboard_port: int | None = None) -> str:
    normalized = normalize_url(value)
    parsed = urlsplit(normalized)
    _, host, port = http_origin(normalized)
    if (
        host != "127.0.0.1"
        or port not in LAB_WEB_PORTS
        or port == dashboard_port
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or normalized not in {normalized_origin(normalized), normalized_origin(normalized) + "/"}
    ):
        raise ValueError("Only a registered root origin on the documented loopback lab ports is allowed.")
    return normalized_origin(normalized)


class DirectLabHTTPClient(HTTPClient):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Do not let system HTTP proxies change the destination of lab requests.
        self.session.trust_env = False

    def get(self, url: str, follow_redirects: bool = False):
        return super().get(lab_origin(url), follow_redirects=False)


def assess_lab(origin: str):
    from webscan.core.deadline import run_isolated_scan

    origin = lab_origin(origin)
    config = ScanConfig(
        timeout=4,
        deadline=10,
        max_response_size=1024 * 1024,
        max_redirects=0,
        allowed_origins=(origin,),
        require_scope=True,
        follow_redirects=False,
        connect_retries=0,
    )
    return run_isolated_scan(
        origin, config, ("headers", "cookies", "response-policy", "html", "tls"), local_lab=True
    )
