"""Resolve installed optional tools without running them."""

import os
import shutil
from pathlib import Path


def executable(name):
    override = os.getenv(f"WEBSCAN_{name.upper()}_BIN")
    if override:
        path = Path(override).expanduser()
        return str(path) if path.is_absolute() and path.is_file() and os.access(path, os.X_OK) else None
    if name == "zap":
        fallback = Path("/Applications/ZAP.app/Contents/Java/zap.sh")
        return shutil.which("zap.sh") or (str(fallback) if os.access(fallback, os.X_OK) else None)
    if name == "bundle":
        default = Path("/opt/homebrew/opt/ruby/bin/bundle")
        if os.access(default, os.X_OK):
            return str(default)
    return shutil.which(name)


def whatweb_directory():
    return Path(
        os.getenv("WEBSCAN_WHATWEB_DIR", str(Path.home() / "Desktop/webscan-tools/WhatWeb"))
    ).expanduser()
