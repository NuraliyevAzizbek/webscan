"""Describe risk from existing findings without assigning unsupported CVSS scores."""

from collections import Counter
from dataclasses import dataclass

from .standards import ASVS, RULE_MAPPINGS, TOP10

# Only rules with a reviewed correspondence belong here.
RULES: dict[str, tuple[str, str, str, tuple[str, ...]]] = {
    "HDR-003": (
        "Framing protection",
        "Browser policy",
        "Restrict framing with CSP frame-ancestors.",
        ("https://cwe.mitre.org/data/definitions/1021.html",),
    ),
    "HDR-008": (
        "Verbose runtime error",
        "Information exposure",
        "Return generic errors and keep full diagnostics in protected logs.",
        ("https://cwe.mitre.org/data/definitions/209.html",),
    ),
    "HDR-009": (
        "Debug metadata",
        "Information exposure",
        "Review whether diagnostic metadata belongs on the public response.",
        (),
    ),
    "HDR-007": (
        "Technology banner",
        "Technology inventory",
        "Review publicly disclosed product metadata.",
        (),
    ),
    "POL-004": (
        "Basic authentication over HTTP",
        "Transport protection",
        "Offer Basic authentication only after HTTPS is established.",
        ("https://cwe.mitre.org/data/definitions/319.html", "https://www.rfc-editor.org/rfc/rfc7617.html"),
    ),
    "HDR-001": (
        "HSTS policy",
        "Transport protection",
        "Configure HSTS for the HTTPS DNS name.",
        ("https://www.rfc-editor.org/rfc/rfc6797",),
    ),
    "HDR-002": (
        "Content Security Policy",
        "Browser policy",
        "Review the effective enforced CSP.",
        ("https://www.w3.org/TR/CSP3/",),
    ),
    "TLS-002": (
        "TLS certificate trust",
        "Transport protection",
        "Review the certificate chain, trust store and expected host identity.",
        (),
    ),
    "POL-001": (
        "Cross-origin response policy",
        "Browser policy",
        "Use explicit trusted origins and review credential requirements.",
        ("https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS",),
    ),
    "HTML-001": (
        "HTTP subresource on an HTTPS page",
        "Browser policy",
        "Reference the declared resource over HTTPS and review the enforced upgrade policy.",
        ("https://www.w3.org/TR/mixed-content/",),
    ),
    "HTML-004": (
        "Password form uses HTTP",
        "Transport protection",
        "Serve the form and its destination over HTTPS.",
        ("https://cwe.mitre.org/data/definitions/319.html",),
    ),
    "HTML-005": (
        "Password form submits using GET",
        "Information exposure",
        "Submit password forms using POST over HTTPS.",
        ("https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/form",),
    ),
    "HTML-006": (
        "Integrity digest metadata",
        "Browser policy",
        "Use supported SRI metadata for the intended resource bytes.",
        ("https://www.w3.org/TR/sri-2/",),
    ),
    "POL-002": (
        "Shared cache and cookies",
        "Cache policy",
        "Use private or no-store for user-specific responses.",
        ("https://www.rfc-editor.org/rfc/rfc9111.html",),
    ),
    "HDR-004": (
        "MIME sniffing protection",
        "Browser policy",
        "Use X-Content-Type-Options: nosniff.",
        (),
    ),
    "HDR-005": (
        "Referrer policy",
        "Browser policy",
        "Review referrer information sharing.",
        (),
    ),
    "HDR-006": (
        "Permissions policy",
        "Browser policy",
        "Restrict unused browser features.",
        (),
    ),
    "HDR-010": (
        "Cross-origin isolation policy",
        "Browser policy",
        "Review isolation requirements.",
        (),
    ),
    "TLS-001": (
        "HTTPS transport",
        "Transport protection",
        "Use verified HTTPS for sensitive traffic.",
        (),
    ),
    "TLS-003": (
        "Certificate expiration",
        "Transport protection",
        "Renew the certificate before expiration.",
        (),
    ),
    "TLS-004": (
        "Certificate identity",
        "Transport protection",
        "Use a certificate matching the intended host and usage.",
        (),
    ),
    "TLS-005": (
        "Self-signed certificate",
        "Transport protection",
        "Review trust requirements for the environment.",
        (),
    ),
    "TLS-006": (
        "Certificate public key",
        "Transport protection",
        "Review certificate key strength.",
        (),
    ),
    "TLS-007": (
        "Certificate signature algorithm",
        "Transport protection",
        "Review certificate signature strength.",
        (),
    ),
    "TLS-008": (
        "Negotiated TLS protocol",
        "Transport protection",
        "Prefer modern TLS protocols.",
        (),
    ),
    "TLS-009": (
        "Negotiated cipher suite",
        "Transport protection",
        "Prefer modern authenticated encryption.",
        (),
    ),
    "HTML-000": (
        "HTML response applicability",
        "Browser policy",
        "Assess an available HTML document.",
        (),
    ),
    "HTML-002": (
        "Cross-origin script or stylesheet",
        "Browser policy",
        "Review the declared resource origin and purpose.",
        (),
    ),
    "HTML-003": (
        "Integrity metadata absent",
        "Browser policy",
        "Consider SRI for static third-party resources.",
        (),
    ),
    "HTML-007": (
        "Cross-origin integrity mode",
        "Browser policy",
        "Review CORS and SRI requirements for the resource.",
        (),
    ),
    "HTML-008": (
        "Declared HTML generator",
        "Technology inventory",
        "Review publicly disclosed generator information.",
        (),
    ),
    "HTML-009": (
        "HTML declaration limit",
        "Browser policy",
        "Review omitted declarations separately.",
        (),
    ),
    "CK-000": (
        "Cookie analysis applicability",
        "Cookie policy",
        "Assess a response that issues cookies.",
        (),
    ),
    "CK-001": (
        "Cookie Secure attribute",
        "Cookie policy",
        "Use HTTPS and set Secure.",
        (),
    ),
    "CK-002": (
        "Cookie HttpOnly attribute",
        "Cookie policy",
        "Use HttpOnly where JavaScript access is unnecessary.",
        (),
    ),
    "CK-003": (
        "Cookie SameSite policy",
        "Cookie policy",
        "Review cross-site cookie requirements.",
        (),
    ),
    "CK-004": (
        "Cookie domain scope",
        "Cookie policy",
        "Prefer the narrowest required domain scope.",
        (),
    ),
    "CK-005": (
        "Cookie path scope",
        "Cookie policy",
        "Review path scope; it is not a security boundary.",
        (),
    ),
    "CK-006": (
        "Cookie prefix requirements",
        "Cookie policy",
        "Review required attributes and client support.",
        (),
    ),
    "CK-007": (
        "Cookie transport",
        "Transport protection",
        "Serve sensitive cookies over HTTPS.",
        (),
    ),
    "CK-008": (
        "Partitioned cookie",
        "Cookie policy",
        "Use Secure on partitioned cookies.",
        (),
    ),
    "CK-009": (
        "Expiring cookie",
        "Cookie policy",
        "Distinguish deletion from active cookies.",
        (),
    ),
    "DEP-001": ("Dependency inventory", "Dependency security", "Review the selected package inventory.", ()),
    "DEP-002": (
        "Reported dependency advisory",
        "Dependency security",
        "Validate applicability and upstream fixed versions.",
        (),
    ),
    "HTML-014": (
        "Cross-origin password form destination",
        "Browser policy",
        "Verify the identity provider.",
        (),
    ),
    "POL-007": ("Ambiguous cache freshness", "Cache policy", "Use one numeric lifetime.", ()),
    "POL-008": ("Mixed cache scope", "Cache policy", "Review the cache field scope.", ()),
    "HTML-010": (
        "Captured resource integrity",
        "Browser policy",
        "Review deployed resource bytes and declared SRI metadata.",
        (),
    ),
    "POL-005": (
        "Captured origin-dependent CORS policy",
        "Browser policy",
        "Review the intended explicit origin allowlist and cache variation.",
        (),
    ),
    "POL-006": (
        "Captured CORS preflight responses",
        "Browser policy",
        "Review the intended origin, method and header permissions.",
        (),
    ),
}


@dataclass(frozen=True)
class RiskItem:
    check_id: str
    severity: str
    confidence: str
    status: str


def risk_summary(items: list[RiskItem]) -> dict:
    concerns = [item for item in items if item.status in {"MISSING", "WARNING"}]
    observed = sum(item.status == "OBSERVED" for item in items)
    categories = Counter(RULES.get(item.check_id, ("", "Other", "", ()))[1] for item in concerns)
    confidence = Counter(item.confidence for item in concerns)
    priorities = Counter(
        "High priority"
        if item.severity in {"HIGH", "CRITICAL"}
        else "Review"
        if item.severity == "MEDIUM"
        else "Monitor"
        for item in concerns
    )
    standards = sorted({ref for item in concerns for ref in RULES.get(item.check_id, ("", "", "", ()))[3]})
    mappings = {
        key: RULE_MAPPINGS[key]
        for key in sorted({item.check_id for item in concerns})
        if key in RULE_MAPPINGS
    }
    return {
        "standards_mapping": mappings,
        "mapping_references": {"owasp_top10_2025": TOP10, "asvs_5_0_0": ASVS} if mappings else {},
        "configuration_concerns": len(concerns),
        "informational_observations": observed,
        "confidence_distribution": dict(confidence),
        "remediation_priority": dict(priorities),
        "categories": dict(categories),
        "related_standards": standards,
    }
