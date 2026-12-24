"""Versioned rule relationships. Coverage labels describe evidence scope, not compliance."""

ASVS = "https://asvs.owasp.org/"
ASVS_FRONTEND = "https://github.com/OWASP/ASVS/blob/master/5.0/en/0x12-V3-Web-Frontend-Security.md"
ASVS_TRANSPORT = "https://github.com/OWASP/ASVS/blob/master/5.0/en/0x21-V12-Secure-Communication.md"
TOP10 = "https://top10.owasp.org/2025/"

TOP10_CONTROLS = (
    "Broken Access Control",
    "Security Misconfiguration",
    "Software Supply Chain Failures",
    "Cryptographic Failures",
    "Injection",
    "Insecure Design",
    "Authentication Failures",
    "Software or Data Integrity Failures",
    "Security Logging and Alerting Failures",
    "Mishandling of Exceptional Conditions",
)

RULE_MAPPINGS = {
    "HDR-008": {"owasp": "A02:2025", "asvs": (), "scope": "Verbose diagnostics in one response"},
    "HDR-001": {"owasp": "A04:2025", "asvs": ("v5.0.0-3.4.1",), "scope": "Observed HSTS directive only"},
    "HDR-002": {"owasp": "A02:2025", "asvs": ("v5.0.0-3.4.3",), "scope": "Observed enforced CSP only"},
    "HDR-004": {"owasp": "A02:2025", "asvs": ("v5.0.0-3.4.4",), "scope": "One response MIME sniffing policy"},
    "POL-001": {
        "owasp": "A02:2025",
        "asvs": ("v5.0.0-3.4.2",),
        "scope": "One response CORS policy, without origin variation",
    },
    "POL-004": {
        "owasp": "A04:2025",
        "asvs": ("v5.0.0-12.2.1",),
        "scope": "Plaintext authentication challenge",
    },
    "TLS-008": {"owasp": "A04:2025", "asvs": ("v5.0.0-12.1.1",), "scope": "One negotiated protocol"},
    "TLS-009": {"owasp": "A04:2025", "asvs": ("v5.0.0-12.1.2",), "scope": "One negotiated cipher suite"},
}


def coverage_matrix():
    """Return the catalogue matrix independently of the evidence in any one scan."""
    return [
        {
            "id": f"A{number:02d}:2025",
            "title": title,
            "status": "PARTIAL_RULE_MAPPING" if rules else "NOT_TESTED",
            "rules": rules,
            "reference": TOP10,
        }
        for number, title in enumerate(TOP10_CONTROLS, 1)
        for rules in [[key for key, item in RULE_MAPPINGS.items() if item["owasp"] == f"A{number:02d}:2025"]]
    ]
