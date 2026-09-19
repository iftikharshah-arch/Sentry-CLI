"""Deterministic checks for machine-verifiable claims in generated report text."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_URL_RE = re.compile(r"https?://[^\s<>'\")\]]+", re.IGNORECASE)


@dataclass(frozen=True)
class GroundingViolation:
    claim_type: str
    value: str


def _strings(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _strings(item)
    elif value is not None:
        yield str(value)


def _valid_ipv4_values(text: str) -> set[str]:
    values = set()
    for candidate in _IPV4_RE.findall(text):
        try:
            values.add(str(ipaddress.ip_address(candidate)))
        except ValueError:
            pass
    return values


def find_ungrounded_claims(text: str, context: dict) -> list[GroundingViolation]:
    """Find objective identifiers in output that do not exist anywhere in context."""
    context_text = "\n".join(_strings(context))
    allowed_cves = {value.upper() for value in _CVE_RE.findall(context_text)}
    allowed_ips = _valid_ipv4_values(context_text)
    allowed_urls = {value.rstrip(".,;") for value in _URL_RE.findall(context_text)}

    violations: list[GroundingViolation] = []
    for value in sorted({item.upper() for item in _CVE_RE.findall(text)} - allowed_cves):
        violations.append(GroundingViolation("cve", value))
    for value in sorted(_valid_ipv4_values(text) - allowed_ips):
        violations.append(GroundingViolation("ip_address", value))
    output_urls = {value.rstrip(".,;") for value in _URL_RE.findall(text)}
    for value in sorted(output_urls - allowed_urls):
        violations.append(GroundingViolation("url", value))
    return violations
