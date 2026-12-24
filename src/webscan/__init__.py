"""WebScan package metadata."""

from importlib.metadata import PackageNotFoundError, version


try:
    __version__ = version("webscan")
except PackageNotFoundError:
    __version__ = "0+unknown"
