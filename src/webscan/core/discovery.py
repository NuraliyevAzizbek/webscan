"""Build a reviewable page list from bounded local documents without network access."""

import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit
from xml.etree import ElementTree

from requests.utils import requote_uri

from webscan.core.pages import MAX_PAGES
from webscan.utils.url_validator import normalize_url, normalized_origin

LIMIT = 1024 * 1024
UNSAFE = re.compile(
    r"(?:^|[^a-z0-9])(?:log[-_]?out|sign[-_]?out|delete|remove|clear|reset|destroy|revoke|"
    r"unsubscribe|deactivate|disable|cancel|confirm|activate|verify|token|password|secret|"
    r"purchase|checkout|update|submit|create|admin|export|download)(?:[^a-z0-9]|$)",
    re.I,
)


def read_document(path: Path) -> str:
    if not path.is_file():
        raise ValueError("Expected a local regular file.")
    with path.open("rb") as stream:
        content = stream.read(LIMIT + 1)
    if len(content) > LIMIT:
        raise ValueError("Input exceeds 1 MiB.")
    return content.decode("utf-8-sig")


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []
        self.base = None
        self.templates = 0

    def handle_starttag(self, tag, attrs):
        if tag == "template":
            self.templates += 1
        if self.templates:
            return
        fields = dict(reversed(attrs))
        if tag == "base" and self.base is None and "href" in fields:
            self.base = fields["href"] or ""
        if tag in ("a", "area") and fields.get("href") and "download" not in fields:
            if len(self.hrefs) >= 2000:
                raise ValueError("Too many links.")
            self.hrefs.append(fields["href"])

    def handle_endtag(self, tag):
        if tag == "template" and self.templates:
            self.templates -= 1


def sitemap_urls(text):
    if "<!" in text or "\x00" in text:
        raise ValueError("XML declarations with DTD or entities are unsupported.")
    try:
        parser = ElementTree.XMLPullParser(events=("start", "end"))
        depth = count = 0
        root = None
        for offset in range(0, len(text), 8192):
            parser.feed(text[offset : offset + 8192])
            for event, element in parser.read_events():
                if event == "start":
                    if root is None:
                        root = element
                    depth += 1
                    count += 1
                    if depth > 32 or count > 20000:
                        raise ValueError("Sitemap XML exceeds structural limits.")
                else:
                    depth -= 1
        parser.close()
    except ElementTree.ParseError:
        raise ValueError("Invalid sitemap XML.") from None
    if root is None or root.tag not in {"urlset", "{http://www.sitemaps.org/schemas/sitemap/0.9}urlset"}:
        raise ValueError("Expected sitemap urlset.")
    ns = root.tag[:-6]
    return [node.text for node in root.findall(f"{ns}url/{ns}loc") if node.text]


def discover(target, settings, html=None, sitemap=None):
    target = normalize_url(target)
    settings.check_target(target)
    origin = normalized_origin(target)
    source = origin + (urlsplit(target).path or "/")
    if UNSAFE.search(unquote(source)) or re.search(r"[A-Za-z0-9_-]{32,}", source):
        source = origin + "/[redacted]"
    if not html and not sitemap:
        raise ValueError("Supply --html-file or --sitemap.")
    inputs = []
    if html:
        parser = Links()
        parser.feed(read_document(html))
        parser.close()
        base = urljoin(target, parser.base or "")
        inputs.append(("html", base, parser.hrefs))
    if sitemap:
        inputs.append(("sitemap", target, sitemap_urls(read_document(sitemap))))
    candidates = {}
    for kind, base, links in inputs:
        if len(links) > 2000:
            raise ValueError("Too many links.")
        for raw in links:
            href = raw.strip()
            if not href or href.startswith("#") or "\\" in href or any(ord(c) < 32 for c in href):
                continue
            try:
                url = normalize_url(urljoin(base, href))
                parts = urlsplit(url)
                if normalized_origin(url) != origin or parts.query or len(url) > 2048:
                    continue
                path = parts.path or "/"
                decoded = unquote(path, errors="strict")
                if (
                    "%" in decoded
                    or "\\" in decoded
                    or ";" in decoded
                    or UNSAFE.search(decoded)
                    or any(c in decoded for c in "?#")
                    or ".." in decoded.split("/")
                    or re.search(r"[A-Za-z0-9_-]{32,}", decoded)
                ):
                    continue
                if any(ord(c) < 32 or ord(c) == 127 for c in decoded):
                    continue
                candidate = requote_uri(origin + path)
                settings.check_target(candidate)
            except ValueError:
                continue
            if candidate not in candidates and len(candidates) >= MAX_PAGES:
                raise ValueError(f"More than {MAX_PAGES} eligible links. Supply a smaller document.")
            sources = candidates.setdefault(candidate, [])
            if kind not in sources:
                sources.append(kind)
    return [
        {
            "id": i,
            "url": url,
            "source_page": source if "html" in kinds else None,
            "sources": kinds,
            "state": "discovered",
        }
        for i, (url, kinds) in enumerate(candidates.items(), 1)
    ]
