
import re
import json
from hashlib import sha256
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from ipaddress import ip_address
from urllib.parse import urlsplit

from requests import Response

from webscan.core.models import (
    Finding,
    Severity,
    Status,
    Confidence
)


REFERENCE = (
    "https://developer.mozilla.org/en-US/docs/"
    "Web/HTTP/Reference/Headers/Set-Cookie"
)


class CookieSecurityScanner:

    CSRF_PATTERN = re.compile(r"(?:^|[._-])(?:[cx]srf(?:token)?|antiforgery)(?=$|[._-])", re.I)

    SESSION_PATTERN = re.compile(
        r"(?:^|[._-])(?:session(?:id|token)?|sessid|auth(?:entication|token|session)?|"
        r"(?:access|refresh)[._-]?token|jwt|phpsessid|jsessionid|sid)(?=$|[._-])",
        re.IGNORECASE
    )

    COOKIE_NAME_PATTERN = re.compile(
        r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$"
    )

    @staticmethod
    def _get_cookie_headers(
        response: Response
    ) -> list[str]:

        raw_headers = getattr(
            response.raw, "headers", None
        )

        if raw_headers is not None:

            if hasattr(raw_headers, "getlist"):
                return raw_headers.getlist("Set-Cookie")

            if hasattr(raw_headers, "get_all"):
                return raw_headers.get_all(
                    "Set-Cookie", []
                ) or []

        if "Set-Cookie" in response.headers:
            raise ValueError(
                "Original Set-Cookie headers unavailable."
            )

        return []

    @staticmethod
    def _parse_cookie(
        header: str
    ) -> tuple[str, dict[str, str]]:

        parts = header.split(";")

        name, separator, _ = (
            parts[0].strip().partition("=")
        )

        if (
            not separator
            or not CookieSecurityScanner
            .COOKIE_NAME_PATTERN.fullmatch(name)
        ):
            raise ValueError("Invalid cookie name.")

        attributes = {}

        for part in parts[1:]:

            key, _, value = (
                part.strip().partition("=")
            )

            if key := key.strip().lower():
                attributes[key] = value.strip()

        return name, attributes

    @staticmethod
    def _is_expiring(attributes: dict[str, str]) -> bool:
        max_age = attributes.get("max-age", "")
        if re.fullmatch(r"-?[0-9]+", max_age):
            return max_age.startswith("-") or not max_age.strip("0")
        if expires := attributes.get("expires"):
            try:
                deadline = parsedate_to_datetime(expires)
                if deadline.tzinfo is None:
                    deadline = deadline.replace(tzinfo=timezone.utc)
                return deadline <= datetime.now(timezone.utc)
            except (ValueError, OverflowError):
                return False
        return False

    def _finding(
        self,
        response: Response,
        check_id: str,
        title: str,
        status: Status,
        severity: Severity,
        evidence: str,
        recommendation: str,
        confidence: Confidence = Confidence.HIGH,
        subject: str = "",
    ) -> Finding:

        return Finding(
            module="Cookie Security",
            check_id=check_id,
            title=title,
            status=status,
            severity=severity,
            description=title,
            evidence=evidence,
            recommendation=recommendation,
            target=response.url,
            confidence=confidence,
            reference=REFERENCE,
            subject=subject,
        )

    def _scan_cookie(
        self,
        response: Response,
        name: str,
        attributes: dict[str, str],
        index: int
    ) -> list[Finding]:

        findings = []

        csrf = bool(self.CSRF_PATTERN.search(name))
        sensitive = not csrf and bool(self.SESSION_PATTERN.search(name))

        url = urlsplit(response.url)
        https = url.scheme == "https"
        path_attribute = attributes.get("path", "")
        scope_path = path_attribute if path_attribute.startswith("/") else url.path.rpartition("/")[0] or "/"
        scope_domain = attributes.get("domain", "").removeprefix(".").lower()
        subject = sha256(json.dumps([name, scope_domain, scope_path]).encode("utf-8")).hexdigest()

        secure = "secure" in attributes
        httponly = "httponly" in attributes

        same_site = attributes.get(
            "samesite", ""
        ).lower()

        def add(
            code,
            title,
            status,
            severity,
            evidence,
            recommendation,
            confidence=Confidence.HIGH
        ):
            findings.append(
                self._finding(
                    response,
                    f"CK-{code}-{index}",
                    f"{name}: {title}",
                    status,
                    severity,
                    evidence,
                    recommendation,
                    confidence,
                    subject,
                )
            )

        if "max-age" in attributes and not re.fullmatch(r"-?[0-9]+", attributes["max-age"]):
            add("010", "Max-Age syntax", Status.OBSERVED, Severity.INFO,
                "Non-integer Max-Age. Effective lifetime was not established.",
                "Use a decimal integer and review the fallback expiry.")
        if "expires" in attributes:
            try:
                parsedate_to_datetime(attributes["expires"])
            except (ValueError, OverflowError):
                add("011", "Expires syntax", Status.OBSERVED, Severity.INFO,
                    "Expires could not be parsed. Browser behavior was not tested.",
                    "Use an HTTP date and review Max-Age precedence.")
        # Secure flag
        add(
            "001",
            "Secure",
            Status.PASS if secure else Status.MISSING,
            Severity.INFO if secure else (
                Severity.MEDIUM
                if sensitive else Severity.LOW
            ),
            "Secure flag present."
            if secure else "Secure flag missing.",
            "Use HTTPS and set the Secure attribute.",
            Confidence.HIGH
        )

        role = ("Possible CSRF token by name. JavaScript access may be intentional." if csrf else
                "Possible session cookie by name." if sensitive else "Cookie purpose is unknown.")
        # HttpOnly flag
        add(
            "002",
            "HttpOnly",
            Status.PASS if httponly else (
                Status.MISSING if sensitive else Status.OBSERVED if csrf else Status.SKIPPED
            ),
            Severity.MEDIUM
            if sensitive and not httponly
            else Severity.INFO,
            role + (" HttpOnly flag present." if httponly else " HttpOnly flag absent."),
            "Enable HttpOnly for cookies that do not "
            "require JavaScript access.",
            Confidence.MEDIUM
            if not httponly else Confidence.HIGH
        )

        # SameSite policy
        if "samesite" not in attributes:

            status = Status.MISSING
            severity = (
                Severity.LOW
                if sensitive else Severity.INFO
            )
            evidence = (
                "No explicit SameSite policy; "
                "browser defaults may apply."
            )

        elif same_site not in {
            "strict", "lax", "none"
        }:

            status = Status.WARNING
            severity = Severity.LOW
            evidence = "Unrecognized SameSite value."

        elif same_site == "none" and not secure:

            status = Status.WARNING
            severity = Severity.LOW
            evidence = (
                "SameSite=None without Secure; "
                "modern browsers may reject this cookie."
            )

        elif same_site == "none":

            status = Status.OBSERVED
            severity = Severity.INFO
            evidence = (
                "Cross-site cookie delivery is permitted."
            )

        else:

            status = Status.PASS
            severity = Severity.INFO
            evidence = f"SameSite={same_site}"

        add(
            "003",
            "SameSite",
            status,
            severity,
            evidence,
            "Use Lax or Strict where compatible. "
            "Use None with Secure only when required.",
            Confidence.MEDIUM
        )

        domain = attributes.get("domain", "").removeprefix(".").lower()
        hostname = url.hostname or ""
        if domain:
            try:
                ip_address(hostname)
                dns_host = False
                parent = False
            except ValueError:
                dns_host = True
                parent = hostname.endswith(f".{domain}")
            mismatch = domain != hostname and not parent
            review = mismatch or (sensitive and dns_host)
            if mismatch:
                evidence = "Domain does not match the issuing host."
            elif parent:
                evidence = "Domain is a parent of the issuing host."
            else:
                evidence = "Explicit Domain matches the issuing host. DNS subdomains may share the cookie."
            add(
                "004", "Domain Scope", Status.WARNING if review else Status.OBSERVED,
                Severity.LOW if review else Severity.INFO, evidence,
                "Use host-only cookies unless subdomain sharing is required.",
                Confidence.HIGH if mismatch else Confidence.MEDIUM,
            )
        else:
            add(
                "004", "Domain Scope", Status.PASS, Severity.INFO,
                "Host-only scope is indicated.", "Maintain the narrowest required scope.",
            )

        # Path scope: informational only
        path = attributes.get("path")

        add(
            "005",
            "Path Scope",
            Status.PASS,
            Severity.INFO,
            "Root path scope."
            if path == "/" else (
                "Explicit path configured."
                if path else "Default path applies."
            ),
            "Use the required path scope. "
            "Cookie Path is not a security boundary."
        )

        prefix_name = name.lower()
        if prefix_name.startswith(("__secure-", "__host-", "__http-")):
            violations = []
            if not secure:
                violations.append("Secure is required.")
            if not https and url.hostname != "localhost":
                violations.append("HTTPS origin is required.")
            if prefix_name.startswith("__host-"):
                if domain:
                    violations.append("Domain attribute is forbidden.")
                if attributes.get("path") != "/":
                    violations.append("Path must be /.")
            if prefix_name.startswith(("__http-", "__host-http-")) and not httponly:
                violations.append("HttpOnly is required.")
            add(
                "006", "Prefix Requirements", Status.WARNING if violations else Status.PASS,
                Severity.LOW if violations else Severity.INFO,
                " ".join(violations) or "Prefix requirements satisfied.",
                "Review the cookie prefix attributes and client support.",
            )

        if "partitioned" in attributes:
            add(
                "008", "Partitioned Cookie", Status.OBSERVED if secure else Status.WARNING,
                Severity.INFO if secure else Severity.LOW,
                "Partitioned and Secure attributes present." if secure else "Partitioned requires Secure.",
                "Set Secure on partitioned cookies.",
            )

        # Transport observation
        if not https:

            add(
                "007",
                "HTTP Transport",
                Status.WARNING,
                Severity.MEDIUM
                if sensitive else Severity.LOW,
                "Cookie header received over HTTP.",
                "Serve sensitive cookies over HTTPS."
            )

        return findings

    def scan(
        self, response: Response
    ) -> list[Finding]:

        findings = []

        try:
            headers = self._get_cookie_headers(response)

        except ValueError:

            return [
                self._finding(
                    response,
                    "CK-000",
                    "Cookie Analysis",
                    Status.ERROR,
                    Severity.INFO,
                    "Original cookie headers unavailable.",
                    "Preserve individual Set-Cookie headers."
                )
            ]

        if not headers:

            return [
                self._finding(
                    response,
                    "CK-000",
                    "Cookie Analysis",
                    Status.SKIPPED,
                    Severity.INFO,
                    "No Set-Cookie headers in this response.",
                    "Evaluate responses that issue cookies, "
                    "such as authorized login flows."
                )
            ]

        for index, header in enumerate(headers, 1):

            try:
                name, attributes = self._parse_cookie(
                    header
                )

            except ValueError:

                findings.append(
                    self._finding(
                        response,
                        f"CK-ERR-{index}",
                        "Cookie Parsing",
                        Status.ERROR,
                        Severity.INFO,
                        "Malformed cookie header.",
                        "Review Set-Cookie syntax."
                    )
                )

                continue

            if self._is_expiring(attributes):
                findings.append(self._finding(
                    response, f"CK-009-{index}", f"{name}: Expiring Cookie", Status.SKIPPED,
                    Severity.INFO, "Expiration directives indicate cookie removal.",
                    "Evaluate attributes on responses that issue an active cookie.",
                ))
                continue
            findings.extend(
                self._scan_cookie(
                    response,
                    name,
                    attributes,
                    index
                )
            )

        return findings
