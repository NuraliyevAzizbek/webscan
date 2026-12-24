"""Derive stable, privacy-preserving identities for local workspace data."""

import hashlib
import hmac
import json
from urllib.parse import urlsplit

from webscan.utils.url_validator import http_origin, normalize_url, normalized_origin

safe_origin = normalized_origin


def target_identity(value: str, secret: str) -> str:
    parts = urlsplit(normalize_url(value))
    return identity(secret, [safe_origin(value), parts.path or "/", parts.query])


def identity(secret: str, value: object) -> str:
    encoded = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return hmac.new(secret.encode(), encoded, hashlib.sha256).hexdigest()


def matches_target(candidate: str, origin: str, source: str) -> bool:
    try:
        if "://" in candidate:
            return safe_origin(candidate) == origin
        if source not in {"nmap", "nikto", "sslyze"} or any(char in candidate for char in "/?#@"):
            return False
        scheme, host, _ = http_origin(origin)
        if source == "nmap":
            bare = candidate.strip("[]")
            possibly_ip = f"[{bare}]" if ":" in bare else bare
            return http_origin(normalize_url(f"{scheme}://{possibly_ip}"))[1] == host
        return safe_origin(f"{scheme}://{candidate}") == origin
    except ValueError:
        return False
