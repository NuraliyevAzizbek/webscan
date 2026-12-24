"""Settings for a single WebScan HTTP assessment."""

import json
import math
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from webscan.utils.url_validator import http_origin, normalize_url


@dataclass(frozen=True)
class ScanConfig:
    """Validated configuration for transport, target scope and module selection."""
    timeout: float = 10.0
    max_response_size: int = 5 * 1024 * 1024
    max_redirects: int = 5
    follow_redirects: bool = False
    connect_retries: int = 0
    request_interval: float = 0.0
    allowed_origins: tuple[str, ...] = ()
    modules: tuple[str, ...] = ()
    require_scope: bool = False
    deadline: float | None = None

    def __post_init__(self) -> None:
        if (
            type(self.timeout) not in (int, float)
            or not 0.1 <= self.timeout <= 120
            or not math.isfinite(self.timeout)
        ):
            raise ValueError("timeout must be between 0.1 and 120 seconds.")
        if self.deadline is not None and (
            type(self.deadline) not in (int, float) or not 0.1 <= self.deadline <= 600
        ):
            raise ValueError("deadline must be between 0.1 and 600 seconds.")
        if type(self.max_response_size) is not int or not 1 <= self.max_response_size <= 32 * 1024 * 1024:
            raise ValueError("max_response_size must be between 1 and 33554432 bytes.")
        if type(self.max_redirects) is not int or not 0 <= self.max_redirects <= 10:
            raise ValueError("max_redirects must be between 0 and 10.")
        if type(self.follow_redirects) is not bool:
            raise ValueError("follow_redirects must be a boolean.")
        if type(self.require_scope) is not bool:
            raise ValueError("require_scope must be a boolean.")
        if self.require_scope and not self.allowed_origins:
            raise ValueError("require_scope requires a nonempty allowed_origins list.")
        if type(self.connect_retries) is not int or not 0 <= self.connect_retries <= 3:
            raise ValueError("connect_retries must be between 0 and 3.")
        if type(self.request_interval) not in (int, float) or not 0 <= self.request_interval <= 30:
            raise ValueError("request_interval must be between 0 and 30 seconds.")

        for origin in self.allowed_origins:
            parsed = urlsplit(normalize_url(origin))
            if "://" not in origin or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
                raise ValueError("allowed_origins must contain only absolute HTTP(S) origins.")

    def check_target(self, target: str) -> None:
        if self.allowed_origins and http_origin(target) not in {
            http_origin(origin.strip()) for origin in self.allowed_origins
        }:
            raise ValueError("Target is outside the configured allowed_origins.")


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for name, value in pairs:
        if name in fields:
            raise ValueError(f"Duplicate configuration field: {name!r}.")
        fields[name] = value
    return fields


def load_config(path: Path | None) -> ScanConfig:
    """Read a size-bounded JSON file or return the built-in defaults."""
    if path is None:
        return ScanConfig()

    try:
        if not path.is_file():
            raise ValueError("Configuration must be a regular file.")
        with path.open("rb") as source:
            content = source.read(65537)
        if len(content) > 65536:
            raise ValueError("Configuration exceeds 64 KiB.")
        data = json.loads(content, object_pairs_hook=_unique_fields)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("Could not read the JSON configuration.") from error

    if not isinstance(data, dict) or data.keys() - ScanConfig.__dataclass_fields__.keys():
        raise ValueError("Configuration must be an object containing supported settings.")
    for key in ("allowed_origins", "modules"):
        if key in data:
            values = data[key]
            if not isinstance(values, list) or not all(isinstance(value, str) and value.strip() for value in values):
                raise ValueError(f"{key} must be a list of nonempty strings.")
            data[key] = tuple(values)
    return ScanConfig(**data)
