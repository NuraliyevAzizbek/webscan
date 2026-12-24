"""Work with SRI metadata and verify explicitly supplied local resource bytes."""

from base64 import b64decode
from hashlib import new
from hmac import compare_digest
from pathlib import Path
import re


_DIGEST_SIZES = {"sha256": 32, "sha384": 48, "sha512": 64}


def integrity_digests(metadata: str) -> dict[str, list[bytes]]:
    if len(metadata) > 65_536:
        return {}
    digests: dict[str, list[bytes]] = {}
    for token in metadata.split():
        algorithm, _, encoded = token.partition("?")[0].partition("-")
        if algorithm not in _DIGEST_SIZES or not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", encoded):
            continue
        try:
            decoded = b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        except ValueError:
            continue
        digests.setdefault(algorithm, []).append(decoded)
    return digests


def supported_integrity(metadata: str) -> bool:
    digests = integrity_digests(metadata)
    if not digests:
        return False
    strongest = max(digests, key=_DIGEST_SIZES.__getitem__)
    return any(len(value) == _DIGEST_SIZES[strongest] for value in digests[strongest])


def verify_local_integrity(resource: Path, metadata: str) -> tuple[str, bool]:
    """Check local bytes against any digest for the strongest supported algorithm."""
    digests = integrity_digests(metadata)
    if not digests:
        raise ValueError("No parseable SHA-256, SHA-384 or SHA-512 integrity metadata supplied.")
    if not resource.is_file():
        raise ValueError("Resource must be a regular local file.")
    algorithm = max(digests, key=_DIGEST_SIZES.__getitem__)
    expected_digests = [value for value in digests[algorithm] if len(value) == _DIGEST_SIZES[algorithm]]
    if not expected_digests:
        raise ValueError(f"Invalid integrity metadata: malformed digest ({algorithm}).")
    digest = new(algorithm)
    with resource.open("rb") as source:
        while chunk := source.read(65536):
            digest.update(chunk)
    actual = digest.digest()
    return algorithm, any(compare_digest(actual, expected) for expected in expected_digests)
