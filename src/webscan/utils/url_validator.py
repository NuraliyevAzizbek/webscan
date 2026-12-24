
import re
from ipaddress import IPv4Address, IPv6Address
from urllib.parse import urlsplit


_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_IPV6_AUTHORITY = re.compile(r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?")


def http_origin(url: str) -> tuple[str, str | None, int]:
    parsed = urlsplit(url)
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    host = parsed.hostname
    if host and ":" in host:
        host = str(IPv6Address(host))
    return parsed.scheme, host, port


def normalize_url(url: str) -> str:
    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url) or "\\" in url:
        raise ValueError("URL cannot contain whitespace, control characters or backslashes.")

    if re.fullmatch(r"\[[^\]]*\]\(.*\)", url):
        raise ValueError("Enter a raw URL, not a Markdown link.")

    if "://" not in url:
        url = "https://" + url

    parsed = urlsplit(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are supported.")

    host = parsed.hostname
    if not host:
        raise ValueError("Invalid target URL.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in URLs are not supported.")

    if parsed.netloc.endswith(":"):
        raise ValueError("Port cannot be empty.")

    if parsed.port == 0:
        raise ValueError("Port must be between 1 and 65535.")

    if parsed.netloc.startswith("["):
        if not _IPV6_AUTHORITY.fullmatch(parsed.netloc):
            raise ValueError("Invalid IPv6 authority.")
        IPv6Address(host)
    else:
        try:
            dns_name = host.encode("idna").decode("ascii").removesuffix(".")
        except UnicodeError as error:
            raise ValueError("Invalid hostname.") from error
        if len(dns_name) > 253 or any(not _DNS_LABEL.fullmatch(label) for label in dns_name.split(".")):
            raise ValueError("Invalid hostname.")
        if dns_name.replace(".", "").isdigit():
            IPv4Address(dns_name)
            if dns_name != host:
                raise ValueError("Use a canonical IPv4 address.")

    return url



def normalized_origin(value: str) -> str:
    """Return a validated HTTP(S) origin without path, query, fragment or credentials."""
    scheme, host, port = http_origin(normalize_url(value))
    authority = f"[{host}]" if host and ":" in host else host
    suffix = "" if port == (443 if scheme == "https" else 80) else f":{port}"
    return f"{scheme}://{authority}{suffix}"
