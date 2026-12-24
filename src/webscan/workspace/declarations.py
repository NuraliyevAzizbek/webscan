"""Extract privacy-minimized HTML declarations for an offline assessment job."""

from html import escape
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from webscan.utils.integrity import supported_integrity

from .privacy import identity, safe_origin

MAX_CAPTURE = 128 * 1024
MAX_DECLARATIONS = 400
_TAGS = {
    "base",
    "script",
    "link",
    "img",
    "iframe",
    "audio",
    "video",
    "source",
    "embed",
    "form",
    "input",
    "button",
    "template",
    "object",
    "track",
}
_VOID = {"base", "link", "img", "source", "embed", "input", "track"}


class Declarations(HTMLParser):
    def __init__(self, origin: str, key: str):
        super().__init__(convert_charrefs=True)
        self.origin = origin
        self.base = origin + "/"
        self.key = key
        self.parts: list[str] = []
        self.truncated = False
        self._base_seen = False
        self._template_depth = 0

    def _url(self, value: str) -> str | None:
        if not value.strip():
            return None
        try:
            url = urljoin(self.base, value)
            if urlsplit(url).scheme not in {"http", "https"}:
                return None
            origin = safe_origin(url)
        except ValueError:
            return None
        if origin != self.origin:
            scheme = urlsplit(origin).scheme
            if origin.split("://", 1)[1] == self.origin.split("://", 1)[1]:
                origin = scheme + "://" + self.origin.split("://", 1)[1]
            else:
                origin = scheme + "://d-" + identity(self.key, origin)[:20] + ".invalid"
        return origin + "/resource-" + identity(self.key, url)[:20]

    def handle_starttag(self, tag, attributes):
        if tag not in _TAGS:
            return
        if len(self.parts) >= MAX_DECLARATIONS:
            self.truncated = True
            return
        # The shared scanner ignores declarations inside inert templates.
        if tag == "template":
            self._template_depth += 1
        if self._template_depth:
            return
        raw = {name: value or "" for name, value in reversed(attributes)}
        values = {}
        for name in (
            {"src", "href", "action", "formaction"}
            | ({"data"} if tag == "object" else {"poster"} if tag == "video" else set())
        ) & raw.keys():
            sanitized = self._url(raw[name])
            if sanitized:
                values[name] = sanitized
        if tag == "base":
            if not self._base_seen and "href" in values:
                self.base = urljoin(self.base, raw["href"])
                self._base_seen = True
            return
        for name in ("method", "formmethod"):
            if name in raw:
                method = raw[name].strip().lower()
                values[name] = method if method in {"get", "post", "dialog"} else "get"
        if "rel" in raw and "stylesheet" in raw["rel"].lower().split():
            values["rel"] = "stylesheet"
        if "type" in raw:
            known = {
                "password",
                "submit",
                "image",
                "reset",
                "button",
                "module",
                "application/json",
                "application/ld+json",
                "importmap",
            }
            values["type"] = raw["type"].strip().lower() if raw["type"].strip().lower() in known else "text"
        for name in {"disabled", "form", "crossorigin"} & raw.keys():
            values[name] = name
        if raw.get("name"):
            values["name"] = "field"
        if raw.get("integrity", "").strip():
            # Only syntax is assessed by the shared HTML module. Never retain the supplied digest.
            values["integrity"] = (
                "sha256-" + "A" * 43 + "=" if supported_integrity(raw["integrity"]) else "invalid"
            )
        attrs = "".join(f' {name}="{escape(value, quote=True)}"' for name, value in values.items())
        self.parts.append(f"<{tag}{attrs}>")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "template" and self._template_depth:
            self._template_depth -= 1
        elif tag in _TAGS - _VOID and not self._template_depth:
            if len(self.parts) < MAX_DECLARATIONS:
                self.parts.append(f"</{tag}>")
            else:
                self.truncated = True


def minimize_capture(content: bytes, origin: str, key: str) -> tuple[str, bool]:
    if not content or len(content) > MAX_CAPTURE:
        raise ValueError("HTML capture must be between 1 byte and 128 KiB.")
    parser = Declarations(origin, key)
    parser.feed(content.decode("utf-8-sig"))
    parser.close()
    return "".join(parser.parts), parser.truncated
