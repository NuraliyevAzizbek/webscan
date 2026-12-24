"""Inspect resources and forms declared in the fetched HTML response."""

from dataclasses import dataclass
from hashlib import sha256
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from requests import Response

from webscan.core.models import Confidence, Finding, Severity, Status
from webscan.utils.integrity import supported_integrity
from webscan.utils.url_validator import http_origin

MIXED_CONTENT = "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"
INTEGRITY = "https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Subresource_Integrity"
FORM = "https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/form"
MAX_DECLARATIONS = 1000


class _DeclarationLimit(Exception):
    pass


@dataclass
class HtmlForm:
    action: str
    method: str
    line: int
    has_password: bool = False


@dataclass(frozen=True)
class HtmlResource:
    tag: str
    source: str
    integrity: str
    crossorigin: bool
    line: int


class DocumentParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.inventory = {"form": 0, "script": 0, "iframe": 0}
        self.frames = []
        self.inline = 0
        self.base: str | None = None
        self.resources: list[HtmlResource] = []
        self.forms: list[HtmlForm] = []
        self.submissions: list[tuple[HtmlForm, str, str, int]] = []
        self.referrers: list[tuple[str, int]] = []
        self.generators: list[tuple[str, int]] = []
        self.current_form: HtmlForm | None = None
        self.in_template = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "template":
            self.in_template += 1
        if self.in_template:
            return
        if len(self.resources) + len(self.forms) + len(self.submissions) + len(self.generators) + len(self.referrers) + len(self.frames) >= MAX_DECLARATIONS:
            raise _DeclarationLimit
        values = {key: value or "" for key, value in reversed(attrs)}
        line, _ = self.getpos()
        if tag in self.inventory:
            self.inventory[tag] += 1
        if tag == "script" and "src" not in values and values.get("type", "").strip().lower() in {
            "", "module", "text/javascript", "application/javascript"
        }:
            self.inline += 1
        if tag == "iframe":
            tokens = set(values.get("sandbox", "").lower().split())
            mode = ("absent" if "sandbox" not in values else
                    "allows scripts and same-origin" if {"allow-scripts", "allow-same-origin"} <= tokens
                    else "restricted" if not tokens else "present with tokens")
            self.frames.append((mode, line, values.get("src", "")))
        if tag == "base" and self.base is None and "href" in values:
            self.base = values["href"]
        if tag == "meta" and values.get("name", "").lower() == "generator":
            if generator := " ".join(values.get("content", "").split())[:160]:
                self.generators.append((generator, line))
        if tag == "meta" and values.get("name", "").lower() == "referrer":
            self.referrers.append((values.get("content", "").strip().lower(), line))
        if tag == "form" and self.current_form is None:
            self.current_form = HtmlForm(values.get("action", ""), values.get("method", "get"), line)
            self.forms.append(self.current_form)
        if tag == "input" and self.current_form and values.get("type", "").lower() == "password":
            if values.get("name") and "disabled" not in values and "form" not in values:
                self.current_form.has_password = True
        button_type = values.get("type", "submit").lower()
        submit_button = tag == "button" and button_type not in {"button", "reset"}
        submit_input = tag == "input" and button_type in {"submit", "image"} and "type" in values
        if (
            self.current_form and (submit_button or submit_input)
            and "disabled" not in values and "form" not in values
            and {"formaction", "formmethod"} & values.keys()
        ):
            form = self.current_form
            self.submissions.append((form, values.get("formaction", form.action),
                                     values.get("formmethod", form.method), line))
        if tag in {"script", "iframe", "img", "audio", "video", "source", "embed", "track"}:
            resource = values.get("src")
        elif tag == "object":
            resource = values.get("data")
        elif tag == "link" and "stylesheet" in values.get("rel", "").lower().split():
            resource = values.get("href")
        else:
            resource = None
        if tag == "script" and values.get("type", "").lower() in {"application/json", "application/ld+json", "importmap"}:
            resource = None
        if tag == "video" and values.get("poster"):
            self.resources.append(HtmlResource("video poster", values["poster"], "", False, line))
            if resource and len(self.resources) + len(self.forms) + len(self.submissions) + len(self.generators) + len(self.referrers) + len(self.frames) >= MAX_DECLARATIONS:
                raise _DeclarationLimit
        if resource:
            uses_cors = "crossorigin" in values or (tag == "script" and values.get("type", "").lower() == "module")
            self.resources.append(HtmlResource(tag, resource, values.get("integrity", ""), uses_cors, line))

    def handle_endtag(self, tag: str) -> None:
        if tag == "template" and self.in_template:
            self.in_template -= 1
        elif tag == "form" and not self.in_template:
            self.current_form = None


def _resolve(base: str, value: str) -> str | None:
    try:
        url = urljoin(base, value.strip())
        if urlsplit(url).scheme in {"http", "https"} and http_origin(url)[1]:
            return url
    except ValueError:
        pass
    return None


def _safe_origin(url: str) -> str:
    scheme, host, port = http_origin(url)
    if host and ":" in host:
        host = f"[{host}]"
    suffix = "" if (scheme, port) in {("https", 443), ("http", 80)} else f":{port}"
    return f"{scheme}://{host}{suffix}"


class DocumentSecurityScanner:
    def scan(self, response: Response) -> list[Finding]:
        content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "text/html" or not 200 <= response.status_code < 300 or response.status_code in (204, 205):
            return [Finding(
                module="HTML Security", title="HTML source analysis", severity=Severity.INFO, status=Status.SKIPPED,
                description="Checks static resource and form declarations in HTML source.",
                evidence="The response is outside the successful text/html scope.",
                recommendation="Evaluate a successful HTML response.", check_id="HTML-000", target=response.url,
            )]
        return self.scan_html(response.text, response.url, response.headers.get("Content-Security-Policy", ""))

    def scan_html(self, html: str, target: str, enforced_csp: str = "") -> list[Finding]:
        """Assess declarations in memory without fetching referenced resources."""
        parser = DocumentParser()
        truncated = False
        try:
            parser.feed(html)
            parser.close()
        except _DeclarationLimit:
            truncated = True
        base = _resolve(target, parser.base or "") or target
        document_origin = http_origin(target)
        findings: list[Finding] = []

        def record(
            check_id: str, title: str, evidence: str, recommendation: str, reference: str,
            severity: Severity = Severity.INFO, *, subject: str = "",
        ) -> None:
            findings.append(Finding(
                module="HTML Security", title=title, severity=severity,
                status=Status.OBSERVED if severity is Severity.INFO else Status.WARNING,
                description="Observed in the fetched HTML source.",
                evidence=evidence, recommendation=recommendation, check_id=check_id,
                target=target, confidence=Confidence.MEDIUM, reference=reference,
                subject=subject,
            ))

        if parser.inline:
            record("HTML-012", "Inline script declarations",
                   f"{parser.inline} script elements without src. Execution was not tested.",
                   "Review the effective script policy and nonce or hash requirements.", "https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/script")
        for index, (mode, line, src) in enumerate(parser.frames):
            key = sha256(f"{target}|{index}|{src}".encode()).hexdigest()
            record("HTML-013", "Iframe sandbox declaration", f"Line {line}: sandbox {mode}.",
                   "Review permissions and trust boundaries for the embedded document.",
                   "https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/iframe", subject=key)
        for value, line in parser.referrers:
            if value in {"unsafe-url", "no-referrer-when-downgrade"}:
                record("HTML-011", "Permissive meta referrer declaration",
                       f"Line {line}: meta referrer={value}. Runtime behavior was not tested.",
                       "Review document and element referrer policies.",
                       "https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/meta/name",
                       subject=value)
        csp_directives = enforced_csp.replace(",", ";").split(";")
        upgrade_insecure = any(directive.strip().lower() == "upgrade-insecure-requests" for directive in csp_directives)
        for generator, line in parser.generators:
            record("HTML-008", "Declared HTML generator", f"Line {line}: {generator}.",
                   "Review whether generator metadata needs to be public.",
                   "https://html.spec.whatwg.org/multipage/semantics.html#meta-generator", subject=generator)
        for item in parser.resources:
            resource = _resolve(base, item.source)
            if not resource:
                continue
            origin = http_origin(resource)
            subject = sha256(f"{item.tag}\0{resource}".encode("utf-8")).hexdigest()
            evidence = f"Line {item.line}: <{item.tag}> references {_safe_origin(resource)}."
            if document_origin[0] == "https" and origin[0] == "http":
                mixed_evidence = evidence + (" The enforced CSP requests HTTPS upgrades." if upgrade_insecure else "")
                record("HTML-001", "HTTP subresource on an HTTPS page", mixed_evidence,
                       "Reference the resource over HTTPS.", MIXED_CONTENT,
                       Severity.INFO if upgrade_insecure else Severity.LOW, subject=subject)
            cross_origin = origin != document_origin
            if cross_origin and item.tag in {"script", "link"}:
                record("HTML-002", "Cross-origin script or stylesheet", evidence,
                       "Review the resource origin and its purpose.", INTEGRITY, subject=subject)
            if item.tag in {"script", "link"}:
                integrity = item.integrity.strip()
                if not integrity and cross_origin:
                    record("HTML-003", "Integrity metadata absent", evidence,
                           "Consider SRI for static third-party scripts and stylesheets.", INTEGRITY, subject=subject)
                elif integrity and not supported_integrity(integrity):
                    record("HTML-006", "No supported integrity digest", evidence,
                           "Supply a valid digest length for the strongest SRI algorithm.", INTEGRITY, Severity.LOW,
                           subject=subject)
                elif cross_origin and not item.crossorigin:
                    record("HTML-007", "Cross-origin integrity mode undeclared", evidence,
                           "Check that the resource is requested using CORS and permits integrity verification.", INTEGRITY,
                           subject=subject)

        submissions = [(form, form.action, form.method, form.line, False) for form in parser.forms]
        submissions.extend((*submission, True) for submission in parser.submissions)
        for form, address, method, line, is_override in submissions:
            if not form.has_password or method.strip().lower() == "dialog":
                continue
            action = _resolve(base, address) if address else target
            if not action:
                continue
            subject = sha256(action.encode("utf-8")).hexdigest()
            evidence = f"Line {line}: password form destination {_safe_origin(action)}."
            insecure = http_origin(action)[0] == "http" or document_origin[0] == "http"
            cross_origin = http_origin(action) != document_origin
            if cross_origin:
                evidence += " Destination differs from the document origin."
            if cross_origin and not insecure:
                record("HTML-010", "Cross-origin password form destination", evidence,
                       "Verify the intended identity provider. No submission was performed.",
                       FORM, subject=subject)
            if insecure:
                record("HTML-004", "Password form uses HTTP", evidence,
                       "Serve the form and its destination over HTTPS.", FORM, Severity.MEDIUM, subject=subject)
            if method.strip().lower() != "post":
                title = "Submit control uses GET" if is_override else "Password form defaults to GET"
                record("HTML-005", title, evidence,
                       "Submit password forms with POST over HTTPS.", FORM, Severity.MEDIUM, subject=subject)
        if truncated:
            findings.append(Finding(
                module="HTML Security", title="HTML analysis limit reached", severity=Severity.INFO, status=Status.SKIPPED,
                description="Checks were applied to a bounded prefix of HTML declarations.",
                evidence=f"Analysis stopped after {MAX_DECLARATIONS} declarations.",
                recommendation="Review later declarations separately.", check_id="HTML-009", target=target,
            ))
        return findings
