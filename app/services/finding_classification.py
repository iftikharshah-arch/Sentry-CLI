"""Central compatibility policy for finding evidence classification."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class FindingClassification:
    confidence: str
    verification_status: str
    finding_type: str
    manual_verification_required: bool
    root_cause_key: str


_INFORMATIONAL = {
    "cors_invalid_wildcard_credentials",
}
_OBSERVATION = {
    "exposed_api_documentation",
    "robots_sensitive_path",
    "technology_disclosure",
    "technology_detected",
    "server_information",
}
_HEURISTIC = {"sqli_indicator", "xss_indicator"}
_CONFIGURATION = {
    "missing_security_header",
    "security_header_best_practice",
    "clickjacking_risk",
    "clickjacking_protection_missing",
    "weak_content_security_policy",
    "insecure_cookie_flags",
    "permissive_cors_policy",
    "missing_spf",
    "missing_dmarc",
    "weak_dmarc_policy",
}
_CONTENT_CONFIRMED = {
    "exposed_sensitive_file",
    "directory_listing_enabled",
    "anonymous_ftp_login",
    "unauthenticated_redis_access",
    "unauthenticated_mongodb_access",
}


def classify_candidate(candidate, module_name: str) -> FindingClassification:
    """Apply explicit candidate fields first, otherwise safe category policy."""
    category = candidate.category.strip().lower()
    explicit_confidence = getattr(candidate, "confidence", None)
    explicit_verification = getattr(candidate, "verification_status", None)
    explicit_type = getattr(candidate, "finding_type", None)
    explicit_manual = getattr(candidate, "manual_verification_required", None)
    explicit_root = getattr(candidate, "root_cause_key", None)

    if category in _OBSERVATION:
        defaults = ("high", "observed", "observation", False)
    elif category in _INFORMATIONAL or candidate.severity == "info":
        defaults = ("low", "informational", "informational", False)
    elif category in _HEURISTIC:
        defaults = ("low", "possible", "potential_vulnerability", True)
    elif category in _CONFIGURATION:
        defaults = ("medium", "likely", "configuration", True)
    elif category in _CONTENT_CONFIRMED:
        defaults = ("high", "confirmed", "vulnerability", False)
    else:
        defaults = ("medium", "likely", "potential_vulnerability", True)

    return FindingClassification(
        confidence=(explicit_confidence or defaults[0]).lower(),
        verification_status=(explicit_verification or defaults[1]).lower(),
        finding_type=(explicit_type or defaults[2]).lower(),
        manual_verification_required=defaults[3] if explicit_manual is None else bool(explicit_manual),
        root_cause_key=explicit_root or f"{module_name}:{category}",
    )
