
import json
import re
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
    "https://cheatsheetseries.owasp.org/"
    "cheatsheets/HTTP_Headers_Cheat_Sheet.html"
)


class SecurityHeadersScanner:

    def _finding(
        self,
        response: Response,
        check_id: str,
        title: str,
        status: Status,
        severity: Severity,
        description: str,
        evidence: str,
        recommendation: str,
        confidence: Confidence = Confidence.HIGH
    ) -> Finding:

        return Finding(
            module="Security Headers",
            check_id=check_id,
            title=title,
            status=status,
            severity=severity,
            description=description,
            evidence=evidence,
            recommendation=recommendation,
            target=response.url,
            confidence=confidence,
            reference=REFERENCE
        )

    @staticmethod
    def _parse_csp(policy: str) -> dict[str, list[str]]:
        directives = {}

        for part in policy.split(";"):
            tokens = part.strip().split()

            if tokens:
                name = tokens[0].lower()

                # Browsers use the first duplicate directive.
                directives.setdefault(
                    name,
                    tokens[1:]
                )

        return directives

    def check_hsts(self, response: Response) -> Finding:

        value = response.headers.get(
            "Strict-Transport-Security", ""
        )

        raw_headers = getattr(response.raw, "headers", None)
        values = raw_headers.getlist("Strict-Transport-Security") if hasattr(raw_headers, "getlist") else []
        if values:
            value = values[0]

        title = "Strict-Transport-Security"
        description = "HTTPS transport enforcement."

        status = Status.PASS
        severity = Severity.INFO
        evidence = value
        recommendation = "Maintain the HSTS policy."

        target = urlsplit(response.url)
        try:
            ip_address(target.hostname or "")
            ip_literal = True
        except ValueError:
            ip_literal = False

        if target.scheme != "https":
            status = Status.SKIPPED
            evidence = "Response was received over HTTP."
            recommendation = "Evaluate HSTS over HTTPS."

        elif ip_literal:
            status = Status.SKIPPED
            evidence = "HSTS applies to domain names."
            recommendation = "Evaluate HSTS on the HTTPS DNS name."

        elif not value.strip():
            status = Status.MISSING
            severity = Severity.MEDIUM
            evidence = "HSTS header not found."
            recommendation = "Enable HSTS after validating HTTPS."

        else:
            directives = {}
            include_subdomains = []

            for item in value.split(";"):
                key, separator, val = item.strip().partition("=")
                key = key.strip().lower()
                if key == "includesubdomains":
                    include_subdomains.append(not separator)

                directives.setdefault(
                    key, []
                ).append(val.strip())

            ages = directives.get("max-age", [])
            age = re.fullmatch(r'(?:([0-9]+)|"([0-9]+)")', ages[0]) if len(ages) == 1 else None
            seconds = (age.group(1) or age.group(2)).lstrip("0") if age else ""

            if age is None:
                status = Status.WARNING
                severity = Severity.MEDIUM
                recommendation = "Configure one valid max-age directive."
            elif not seconds:
                status = Status.WARNING
                severity = Severity.MEDIUM
                recommendation = "Use a positive max-age. Zero disables HSTS."
            elif len(seconds) <= 8 and int(seconds) < 31536000:
                status = Status.WARNING
                severity = Severity.LOW
                recommendation = "Consider a one-year max-age after testing."
            elif include_subdomains != [True]:
                status = Status.OBSERVED
                recommendation = "Consider one unvalued includeSubDomains directive if subdomains support HTTPS."

            if len(values) > 1:
                evidence = f"{value}. Multiple HSTS fields were present. Only the first was evaluated."

        return self._finding(
            response, "HDR-001", title,
            status, severity, description,
            evidence, recommendation
        )

    def check_csp(self, response: Response) -> Finding:

        value = response.headers.get(
            "Content-Security-Policy", ""
        )

        title = "Content-Security-Policy"

        description = (
            "Evaluates common CSP configuration weaknesses."
        )

        recommendation = (
            "Use a restrictive CSP with trusted sources, "
            "nonces or hashes where appropriate."
        )

        if not value.strip():

            report_only = response.headers.get(
                "Content-Security-Policy-Report-Only"
            )

            evidence = (
                "Only a report-only policy was found."
                if report_only
                else "Enforced CSP header not found."
            )

            return self._finding(
                response, "HDR-002", title,
                Status.MISSING, Severity.MEDIUM,
                description, evidence, recommendation
            )

        policies = [self._parse_csp(policy) for policy in value.split(",") if policy.strip()]
        per_policy: list[set[str]] = []
        broad_schemes = {"http:", "https:", "data:"}
        for directives in policies:
            issues = set()
            script = directives.get("script-src", directives.get("default-src"))
            if script is None or any(source.lower() == "'unsafe-eval'" for source in script):
                issues.add("Dynamic script evaluation is allowed.")

            for kind, directive in (("elements", "script-src-elem"), ("attributes", "script-src-attr")):
                sources = directives.get(directive, script)
                if sources is None:
                    issues.add(f"Inline script {kind} allowed.")
                    continue
                folded = {source.lower() for source in sources}
                has_nonce = any(
                    re.fullmatch(r"'(?:nonce|sha(?:256|384|512))-[A-Za-z0-9+/_-]+={0,2}'", source)
                    for source in sources
                )
                strict_dynamic = "'strict-dynamic'" in folded
                if "'unsafe-inline'" in folded and not (has_nonce or strict_dynamic):
                    issues.add(f"Inline script {kind} allowed.")
                if kind == "elements":
                    permitted = folded & {"http:", "https:", "data:"}
                    if folded & {"*", "http:"}:
                        permitted.update({"http:", "https:"})
                    broad_schemes.intersection_update(permitted if not strict_dynamic else set())

            object_sources = directives.get("object-src", directives.get("default-src"))
            if object_sources is None or any(source.lower() != "'none'" for source in object_sources):
                issues.add("Object loading is not restricted to 'none'.")
            base_sources = directives.get("base-uri")
            if base_sources is None or set(base_sources) & {"*", "http:", "https:"}:
                issues.add("The base URI is unrestricted or broadly allowed.")
            per_policy.append(issues)

        warnings = sorted(set.intersection(*per_policy)) if per_policy else ["No valid directive list was observed."]
        if policies and broad_schemes:
            warnings.append("The assessed script policies share broad scheme sources.")
        if warnings:
            return self._finding(
                response, "HDR-002", title,
                Status.WARNING, Severity.MEDIUM,
                description,
                "; ".join(dict.fromkeys(warnings)),
                recommendation,
                Confidence.MEDIUM
            )

        return self._finding(
            response, "HDR-002", title,
            Status.PASS, Severity.INFO,
            description, f"Evaluated {len(policies)} enforced policy list(s) together.",
            "Maintain and periodically review the CSP policy."
        )

    def check_clickjacking(
        self, response: Response
    ) -> Finding:

        xfo = response.headers.get(
            "X-Frame-Options", ""
        ).strip().upper()

        csp = response.headers.get(
            "Content-Security-Policy", ""
        )

        policies = [
            self._parse_csp(policy)
            for policy in csp.split(",")
        ]

        frame_policies = [
            policy["frame-ancestors"]
            for policy in policies
            if "frame-ancestors" in policy
        ]

        description = (
            "Evaluates browser framing restrictions."
        )

        recommendation = (
            "Use CSP frame-ancestors with trusted origins "
            "or X-Frame-Options DENY/SAMEORIGIN."
        )

        if frame_policies:

            restricted = any(
                bool(sources) and {source.lower() for source in sources} <= {"'none'", "'self'"}
                for sources in frame_policies
            )

            broadly_allowed = all(
                any(source in {"*", "https:", "http:"} for source in sources)
                for sources in frame_policies
            )
            status = Status.PASS if restricted else (Status.WARNING if broadly_allowed else Status.OBSERVED)
            severity = Severity.LOW if status is Status.WARNING else Severity.INFO

            evidence = (
                f"CSP frame-ancestors: {frame_policies}"
            )

        elif xfo in {"DENY", "SAMEORIGIN"}:
            status = Status.PASS
            severity = Severity.INFO
            evidence = f"X-Frame-Options: {xfo}"

        elif xfo:
            status = Status.WARNING
            severity = Severity.MEDIUM
            evidence = f"Unsupported X-Frame-Options: {xfo}"

        else:
            status = Status.MISSING
            severity = Severity.MEDIUM
            evidence = "No recognized framing policy found."

        return self._finding(
            response, "HDR-003",
            "Clickjacking Protection",
            status, severity, description,
            evidence, recommendation
        )

    def check_nosniff(
        self, response: Response
    ) -> Finding:

        value = response.headers.get(
            "X-Content-Type-Options", ""
        ).strip()

        if value.lower() == "nosniff":
            status = Status.PASS
            severity = Severity.INFO

        elif value:
            status = Status.WARNING
            severity = Severity.LOW

        else:
            status = Status.MISSING
            severity = Severity.LOW

        return self._finding(
            response, "HDR-004",
            "X-Content-Type-Options",
            status, severity,
            "Checks MIME sniffing protection.",
            value or "Header not found.",
            "Set X-Content-Type-Options: nosniff."
        )

    def check_referrer_policy(
        self, response: Response
    ) -> Finding:

        value = response.headers.get(
            "Referrer-Policy", ""
        )

        supported = {
            "no-referrer",
            "no-referrer-when-downgrade",
            "origin",
            "origin-when-cross-origin",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "unsafe-url"
        }

        policies = [
            item.strip().lower()
            for item in value.split(",")
            if item.strip().lower() in supported
        ]

        effective = policies[-1] if policies else ""

        if not value.strip():
            status = Status.MISSING
            severity = Severity.INFO
            evidence = (
                "Header missing; modern browsers "
                "normally apply a restrictive default."
            )

        elif not effective:
            status = Status.WARNING
            severity = Severity.LOW
            evidence = "No recognized referrer policy."

        elif effective in {
            "unsafe-url",
            "no-referrer-when-downgrade"
        }:
            status = Status.WARNING
            severity = Severity.LOW
            evidence = f"Permissive policy: {effective}"

        else:
            status = Status.PASS
            severity = Severity.INFO
            evidence = f"Effective policy: {effective}"

        return self._finding(
            response, "HDR-005",
            "Referrer-Policy",
            status, severity,
            "Controls referrer information disclosure.",
            evidence,
            "Consider strict-origin-when-cross-origin or no-referrer."
        )

    def check_permissions_policy(
        self, response: Response
    ) -> Finding:

        value = response.headers.get(
            "Permissions-Policy", ""
        )

        sensitive_features = {
            "camera",
            "microphone",
            "geolocation",
            "payment",
            "usb"
        }

        unrestricted = []

        for feature in sensitive_features:

            pattern = (
                rf"(?:^|,)\s*{feature}\s*=\s*\*"
                rf"\s*(?:,|$)"
            )

            if re.search(pattern, value, re.IGNORECASE):
                unrestricted.append(feature)

        if not value.strip():
            status = Status.MISSING
            severity = Severity.INFO
            evidence = (
                "No explicit Permissions-Policy; "
                "browser defaults still apply."
            )

        elif unrestricted:
            status = Status.WARNING
            severity = Severity.LOW
            evidence = (
                "Wildcard permissions: "
                + ", ".join(sorted(unrestricted))
            )

        else:
            status = Status.OBSERVED
            severity = Severity.INFO
            evidence = "No checked wildcard matched. Policy syntax and browser support were not verified."

        return self._finding(
            response, "HDR-006",
            "Permissions-Policy",
            status, severity,
            "Checks common sensitive feature permissions.",
            evidence,
            "Restrict unused browser features.",
            Confidence.MEDIUM
        )

    def check_information_disclosure(
        self, response: Response
    ) -> Finding:

        exposed = []

        for header in (
            "Server",
            "X-Powered-By",
            "X-AspNet-Version",
            "X-AspNetMvc-Version"
        ):
            value = response.headers.get(header)

            if value:
                exposed.append(f"{header}: {value[:160]}")

        return self._finding(
            response, "HDR-007",
            "Technology Disclosure",
            Status.OBSERVED if exposed else Status.PASS,
            Severity.INFO,
            "Technology metadata declared by the response. The installed product and version are unverified.",
            "; ".join(exposed) or "No checked headers exposed.",
            "Remove unnecessary technology and version disclosures."
        )

    def check_error_disclosure(self, response: Response) -> Finding | None:
        if not 500 <= response.status_code < 600:
            return None
        content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        json_response = content_type == "application/json" or content_type.endswith("+json")
        if not json_response and content_type not in {"text/html", "text/plain", "application/xhtml+xml"}:
            return None
        sample = (response.content or b"")[:65536]
        if json_response:
            try:
                payload = json.loads(sample)
            except (ValueError, UnicodeError, RecursionError):
                return None
            if not isinstance(payload, dict):
                return None
            traces = [payload.get(key) for key in ("stack", "stackTrace", "stack_trace", "traceback")]
            sample = "\n".join(trace for trace in traces if isinstance(trace, str)).encode("utf-8", "replace")

        signatures = (
            ("Python traceback", rb"Traceback \(most recent call last\):[\s\S]{0,16000}?File [^\r\n]+, line \d+"),
            ("Java exception trace", rb"\b[\w.$]+(?:Exception|Error):[^\r\n]*[\r\n]+\s*at [\w.$]+\([^\r\n()]+:\d+\)"),
            ("PHP fatal error", rb"Fatal error:[\s\S]{0,800}?\.php(?::\d+| on line\s*(?:<[^>]+>\s*)?\d+)"),
            ("JavaScript stack frame", rb"\b(?:Type|Reference|Syntax|Range)Error:[^\r\n]*[\r\n]+\s*at [^\r\n]+:\d+:\d+"),
        )
        detected = [name for name, pattern in signatures if re.search(pattern, sample, re.IGNORECASE)]
        if not detected:
            return None
        return self._finding(
            response, "HDR-008", "Verbose server error", Status.WARNING, Severity.LOW,
            "Recognizable runtime diagnostic markers appeared in a server error response.",
            f"HTTP {response.status_code}. Matched markers: {', '.join(detected)}.",
            "Return a generic error page and keep diagnostic traces in internal logs.",
        )

    def check_debug_metadata(self, response: Response) -> Finding | None:
        headers = [name for name in ("SourceMap", "X-SourceMap", "X-Debug-Token", "X-Debug-Token-Link")
                   if response.headers.get(name, "").strip()]
        if not headers:
            return None
        return self._finding(
            response, "HDR-009", "Debug metadata headers", Status.OBSERVED, Severity.INFO,
            "The response advertises source-map or diagnostic metadata.",
            f"Header names present: {', '.join(headers)}.",
            "Review whether the public response should advertise diagnostic metadata.",
        )

    def check_cross_origin_isolation(self, response: Response) -> Finding | None:
        defaults = {
            "Cross-Origin-Opener-Policy": {"unsafe-none", "same-origin", "same-origin-allow-popups", "noopener-allow-popups", "restrict-properties"},
            "Cross-Origin-Embedder-Policy": {"unsafe-none", "require-corp", "credentialless"},
        }
        observation = []
        for name, values in defaults.items():
            if field := response.headers.get(name, "").strip():
                directive = field.split(";", 1)[0].strip()
                observation.append(f"{name}: {directive if directive in values else 'unrecognized directive'}")
        if not observation:
            return None
        result = self._finding(
            response, "HDR-010", "Cross-origin isolation policy headers", Status.OBSERVED, Severity.INFO,
            "Observed document isolation directives. Runtime browser isolation requires additional context.",
            "; ".join(observation), "Review opener and embedder policies against the application's isolation requirements.",
        )
        result.reference = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy"
        return result

    def scan(self, response: Response) -> list[Finding]:

        findings = [
            self.check_hsts(response),
            self.check_nosniff(response),
            self.check_information_disclosure(response)
        ]
        raw = getattr(response.raw, "headers", None)
        if hasattr(raw, "getlist"):
            for field in ("X-Frame-Options", "X-Content-Type-Options", "Cross-Origin-Resource-Policy",
                          "Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy"):
                values = raw.getlist(field)
                if len(values) > 1:
                    kind = "different" if len({v.strip() for v in values}) > 1 else "identical"
                    item = self._finding(response, "HDR-012", "Repeated policy field", Status.OBSERVED,
                                         Severity.INFO, "Wire header fields were preserved.",
                                         f"{field}: {len(values)} {kind} fields.",
                                         "Check the application and proxy header configuration.")
                    item.subject = field
                    findings.append(item)
        if "Cross-Origin-Resource-Policy" in response.headers:
            policy = response.headers["Cross-Origin-Resource-Policy"].strip()
            recognized = policy in {"same-origin", "same-site", "cross-origin"}
            findings.append(self._finding(
                response, "HDR-011", "Cross-Origin-Resource-Policy",
                Status.OBSERVED if recognized else Status.WARNING,
                Severity.INFO if recognized else Severity.LOW,
                "Resource sharing declaration for no-cors requests.",
                policy if recognized else "Unrecognized or multiple resource policy values.",
                "Choose one policy compatible with intended resource embedding.",
            ))
        if error_disclosure := self.check_error_disclosure(response):
            findings.append(error_disclosure)
        if debug_metadata := self.check_debug_metadata(response):
            findings.append(debug_metadata)

        content_type = response.headers.get(
            "Content-Type", ""
        ).split(";")[0].strip().lower()

        browser_checks = [
            ("HDR-002", "Content-Security-Policy", self.check_csp),
            ("HDR-003", "Clickjacking Protection", self.check_clickjacking),
            ("HDR-005", "Referrer-Policy", self.check_referrer_policy),
            ("HDR-006", "Permissions-Policy", self.check_permissions_policy)
        ]

        is_document = content_type in {
            "text/html",
            "application/xhtml+xml"
        }
        if is_document and 200 <= response.status_code < 300 and response.status_code not in (204, 205):
            if isolation := self.check_cross_origin_isolation(response):
                findings.append(isolation)

        for check_id, title, check in browser_checks:

            if is_document and 200 <= response.status_code < 300 and response.status_code not in (204, 205):
                findings.append(check(response))

            else:
                findings.append(
                    self._finding(
                        response, check_id, title,
                        Status.SKIPPED, Severity.INFO,
                        "Browser document security check.",
                        "Response is not a successful HTML document.",
                        "Evaluate the final HTML document."
                    )
                )

        return sorted(
            findings,
            key=lambda finding: finding.check_id
        )
