"""
Recommendation templates -- REPORT_SPECIFICATION.md section 11.

Rule-based, not AI-generated (ADR-0014 -- keeps this outside
PROJECT_SPECIFICATION.md section 15's explicitly-excluded
"AI-generated remediation suggestions"). Each findings.category maps
to a static template filled via string substitution from the
finding's own fields. Template maintenance for new scanner categories
is a normal code change per the spec, not an ADR.
"""

from dataclasses import dataclass

# Templates reference {placeholder} names that must exist as keys in
# the `context` dict passed to render() for that category -- see
# _TEMPLATE_FIELDS below for what each one expects.
_TEMPLATES: dict[str, str] = {
    "missing_security_header": (
        "Add the `{header_name}` header to all HTTP responses. This mitigates {risk_description}."
    ),
    "outdated_technology": (
        "Upgrade {technology_name} from {detected_version} to a version that resolves {cve_id}."
    ),
    "sqli_indicator": (
        "Review and parameterize the query handling the `{parameter}` parameter on `{endpoint}`; "
        "manually verify this finding, as automated detection is heuristic, not exhaustive."
    ),
    # REPORT_SPECIFICATION.md section 11's example table shows this
    # category as "sensitive_file_exposed" -- the actual scanner
    # (app/scanners/sensitive_file_scanner.py) emits "exposed_sensitive_file"
    # instead. Using the real value here (verified against the scanner
    # source directly, not assumed from the spec's example) since a
    # mismatched key would make every real finding of this type
    # silently fall through to the generic fallback text. Worth
    # flagging to Claude A -- likely just the spec's example table
    # using shorthand, not an intentional different category name.
    "exposed_sensitive_file": (
        "Remove or restrict access to `{path}`, which was found publicly accessible."
    ),
    "xss_indicator": (
        "Review and properly encode/escape output for the `{parameter}` parameter on `{endpoint}`; "
        "manually verify this finding, as automated detection is heuristic, not exhaustive."
    ),
    "weak_tls_protocol": (
        "Disable {protocol} on this host and require a modern TLS version (1.2+)."
    ),
    "tls_certificate_expired": (
        "Renew the TLS certificate for this host; it expired and is no longer trusted by clients."
    ),
    "tls_certificate_invalid": (
        "Investigate and correct the TLS certificate configuration for this host; "
        "verification failed during the scan."
    ),
    "risky_http_methods_enabled": (
        "Disable unnecessary HTTP methods ({methods}) on this host unless explicitly required."
    ),
}

_FALLBACK_TEMPLATE = "Review this finding manually; no automated recommendation is available for this category."


@dataclass(frozen=True)
class Recommendation:
    finding_id: str
    text: str


def render(category: str, context: dict[str, str]) -> str:
    """
    Renders the template for `category` using `context`. Falls back to
    the generic template on either an unknown category OR a template
    that references a placeholder missing from `context` -- a
    half-filled recommendation (literal "{parameter}" left in the
    text) would be worse than the honest fallback string.
    """
    template = _TEMPLATES.get(category)
    if template is None:
        return _FALLBACK_TEMPLATE

    try:
        return template.format(**context)
    except KeyError:
        return _FALLBACK_TEMPLATE


def render_for_finding(finding_id: str, category: str, context: dict[str, str]) -> Recommendation:
    return Recommendation(finding_id=finding_id, text=render(category, context))
