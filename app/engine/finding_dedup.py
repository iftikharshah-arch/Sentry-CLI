"""Evidence-preserving finding deduplication for CLI scan results."""

from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import replace
from urllib.parse import urlsplit

from app.engine.scanners.base import FindingCandidate, ModuleResult

_SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_CONFIDENCE = {"low": 0, "medium": 1, "high": 2}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _host(url: str | None) -> str:
    return (urlsplit(url or "").hostname or "").lower()


def _cve_id(finding: FindingCandidate) -> str | None:
    evidence = finding.response_evidence or {}
    explicit = evidence.get("cve_id")
    if explicit:
        return str(explicit).upper()
    match = _CVE_RE.search(" ".join(filter(None, [finding.title, finding.description, finding.evidence])))
    return match.group(0).upper() if match else None


def equivalence_key(module_name: str, finding: FindingCandidate) -> tuple:
    if finding.root_cause_key:
        return ("root", finding.root_cause_key)
    cve_id = _cve_id(finding)
    if cve_id:
        return ("cve", cve_id, _host(finding.affected_url))
    category = finding.category.lower()
    if category in {"anonymous_ftp_login", "anonymous_service_login"}:
        return ("outcome", "anonymous_ftp", _host(finding.affected_url), 21)
    redis_signal = "redis" in " ".join([category, finding.title, finding.description]).lower()
    if redis_signal and finding.affected_url:
        parsed = urlsplit(finding.affected_url)
        if (parsed.port or 6379) == 6379:
            return ("service", "redis", parsed.hostname, 6379)
    return (
        "finding", category, finding.affected_url or "", finding.parameter_name or "",
        finding.root_cause_key or "", cve_id or "", module_name,
    )


def _rank(module_name: str, finding: FindingCandidate) -> tuple[int, int, int]:
    dedicated = int(module_name not in {"service_scanner", "weak_auth_scanner"})
    return (
        _SEVERITY.get(finding.severity, -1),
        _CONFIDENCE.get((finding.confidence or "low").lower(), -1),
        dedicated,
    )


def deduplicate_module_results(results: list[ModuleResult]) -> list[ModuleResult]:
    """Return copied results with equivalent findings merged into one canonical record."""
    copied = deepcopy(results)
    locations: dict[tuple, tuple[int, int, str]] = {}
    removed: dict[int, set[int]] = {}

    for module_index, result in enumerate(copied):
        for finding_index, finding in enumerate(result.findings):
            key = equivalence_key(result.module_name, finding)
            existing = locations.get(key)
            if existing is None:
                locations[key] = (module_index, finding_index, result.module_name)
                continue
            old_mi, old_fi, old_module = existing
            old = copied[old_mi].findings[old_fi]
            if _rank(result.module_name, finding) > _rank(old_module, old):
                canonical, support = finding, old
                canonical_location = (module_index, finding_index, result.module_name)
                removed.setdefault(old_mi, set()).add(old_fi)
                locations[key] = canonical_location
            else:
                canonical, support = old, finding
                removed.setdefault(module_index, set()).add(finding_index)

            canonical.corroborated_by.append({
                "module_name": old_module if support is old else result.module_name,
                "detection_method": support.detection_method,
                "evidence": support.evidence,
            })
            urls = [url for url in [canonical.affected_url, support.affected_url] if url]
            canonical.affected_urls = list(dict.fromkeys([*canonical.affected_urls, *urls]))

    for module_index, indexes in removed.items():
        copied[module_index].findings = [
            finding for index, finding in enumerate(copied[module_index].findings) if index not in indexes
        ]
    return copied
