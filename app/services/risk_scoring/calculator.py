"""Credibility-oriented risk scoring for scanner findings.

Risk is based on evidence quality as well as theoretical severity.  The engine
accepts finding-level confidence/verification fields when available and uses
conservative category defaults while older Finding rows lack those columns.
Volume is counted by independent root cause, not by raw finding-row count.
"""

from __future__ import annotations

from dataclasses import dataclass


_SEVERITY_PROXY = {
    "critical": 9.0,
    "high": 7.0,
    "medium": 4.5,
    "low": 2.0,
    "info": 0.5,
}

_MODULE_WEIGHTS = {
    "sqli_scanner": 1.2,
    "xss_scanner": 1.2,
    "sensitive_file_scanner": 1.15,
    "tls_scanner": 1.0,
    "technology_scanner": 1.0,
    "security_header_scanner": 0.85,
    "directory_scanner": 0.8,
    "robots_scanner": 0.6,
    "http_method_scanner": 0.9,
    "dns_scanner": 1.0,
    "port_scanner": 1.0,
    "service_scanner": 1.0,
    "api_security_scanner": 0.6,
    "email_security_scanner": 0.8,
}
_DEFAULT_MODULE_WEIGHT = 1.0

_VERIFICATION_FACTORS = {
    "confirmed": 1.0,
    "verified": 1.0,
    "likely": 0.7,
    "potential": 0.5,
    "possible": 0.3,
    "unverified": 0.2,
    "informational": 0.0,
    "observed": 0.0,
}
_CONFIDENCE_FACTORS = {"high": 1.0, "medium": 0.7, "low": 0.3}
_FINDING_TYPE_FACTORS = {
    "vulnerability": 1.0,
    "potential_vulnerability": 0.5,
    "configuration": 0.6,
    "best_practice": 0.25,
    "observation": 0.0,
    "informational": 0.0,
    "technology": 0.0,
}

# Compatibility policy for existing rows created before finding-level
# confidence/verification columns exist. Only categories with known detection
# limitations are listed; unknown categories retain the old neutral behavior.
_LEGACY_CATEGORY_FACTORS = {
    "sqli_indicator": 0.3,
    "xss_indicator": 0.3,
    "exposed_api_documentation": 0.0,
    "robots_sensitive_path": 0.0,
    "technology_disclosure": 0.0,
    "security_header_best_practice": 0.25,
    "clickjacking_protection_missing": 0.5,
    "weak_content_security_policy": 0.25,
    "cors_invalid_wildcard_credentials": 0.0,
}

_VOLUME_WEIGHTED_SCORE_THRESHOLD = 7.0
_VOLUME_MIN_EVIDENCE_FACTOR = 0.7
_VOLUME_ADJUSTMENT_PER_ROOT_CAUSE = 0.5
_VOLUME_ADJUSTMENT_CAP = 2.0
_SCORE_MIN = 0.0
_SCORE_MAX = 10.0


@dataclass(frozen=True)
class RiskBand:
    name: str
    color: str


_BANDS = [
    (0.0, 3.9, RiskBand("Low", "green")),
    (4.0, 6.9, RiskBand("Medium", "yellow")),
    (7.0, 8.9, RiskBand("High", "orange")),
    (9.0, 10.0, RiskBand("Critical", "red")),
]


def band_for_score(score: float) -> RiskBand:
    for low, high, band in _BANDS:
        if low <= score <= high:
            return band
    return _BANDS[-1][2]


@dataclass
class ScoredFinding:
    finding_id: str
    title: str
    severity: str
    module_name: str
    effective_score: float
    weighted_score: float
    evidence_factor: float
    corroboration_factor: float
    root_cause_key: str


def effective_score(finding_cvss: float | None, cve_cvss_scores: list[float], severity: str) -> float:
    candidates = [_SEVERITY_PROXY.get(severity, 0.5)]
    if finding_cvss is not None:
        candidates.append(finding_cvss)
    candidates.extend(cve_cvss_scores)
    return max(candidates)


def confidence_discount(cve_confidences: list[str]) -> float:
    """Discount CVE-derived risk when all associations have weak confidence."""
    normalized = [str(value).lower() for value in cve_confidences]
    if normalized and all(value == "low" for value in normalized):
        # Retain the established CVE-link discount for compatibility. A
        # finding-level LOW confidence (when supplied) is more conservative
        # at 0.3 via finding_evidence_factor.
        return 0.5
    if normalized and all(value in {"low", "medium"} for value in normalized):
        return 0.7
    return 1.0


def _normalized_choice(value) -> str | None:
    if value is None:
        return None
    return str(getattr(value, "value", value)).strip().lower().replace(" ", "_")


def finding_evidence_factor(finding: dict) -> float:
    """Return the strongest applicable evidence-quality discount.

    Explicit structured fields take priority. Multiple supplied dimensions are
    combined conservatively by selecting the lowest factor; a finding cannot
    call itself confirmed while simultaneously declaring low confidence and
    receive full risk credit.
    """
    factors: list[float] = []
    verification = _normalized_choice(finding.get("verification_status"))
    confidence = _normalized_choice(finding.get("confidence"))
    finding_type = _normalized_choice(finding.get("finding_type"))
    lifecycle = _normalized_choice(finding.get("lifecycle"))

    # Observations are inventory/evidence, never risk contributors, even if
    # their detector has high confidence that the observation itself is true.
    if lifecycle in {"observation", "candidate"} or finding_type in {"observation", "informational", "technology"}:
        return 0.0

    if verification in _VERIFICATION_FACTORS:
        factors.append(_VERIFICATION_FACTORS[verification])
    if confidence in _CONFIDENCE_FACTORS:
        factors.append(_CONFIDENCE_FACTORS[confidence])
    if finding_type in _FINDING_TYPE_FACTORS:
        factors.append(_FINDING_TYPE_FACTORS[finding_type])
    if factors:
        return min(factors)

    category = _normalized_choice(finding.get("category"))
    if category in _LEGACY_CATEGORY_FACTORS:
        return _LEGACY_CATEGORY_FACTORS[category]
    if _normalized_choice(finding.get("severity")) == "info":
        return 0.0
    return 1.0


def corroboration_factor(finding: dict, evidence_factor: float) -> float:
    """Apply a small, capped bonus for independent detector agreement.

    Corroboration cannot rescue weak/unverified evidence and cannot exceed a
    15% uplift. Deduplication therefore reduces volume inflation while genuine
    independent confirmation can modestly strengthen the canonical finding.
    """
    if evidence_factor < _VOLUME_MIN_EVIDENCE_FACTOR:
        return 1.0
    entries = finding.get("corroborated_by") or []
    modules = {
        str(item.get("module_name")) for item in entries
        if isinstance(item, dict) and item.get("module_name")
    }
    return min(1.0 + (0.05 * len(modules)), 1.15)


def _root_cause_key(finding: dict) -> str:
    explicit = finding.get("root_cause_key")
    if explicit:
        return str(explicit).strip().lower()
    category = _normalized_choice(finding.get("category"))
    if category:
        # Same category from the same detector is one volume root cause. The
        # individual findings remain visible; they simply cannot manufacture
        # risk through enumeration (e.g. 30 soft-404 file paths).
        return f"{finding.get('module_name', 'unknown')}:{category}"
    return str(finding.get("id", finding.get("title", "unknown")))


def score_findings(findings: list[dict]) -> list[ScoredFinding]:
    scored: list[ScoredFinding] = []
    for finding in findings:
        effective = effective_score(
            finding.get("cvss_score"), finding.get("cve_cvss_scores", []), finding["severity"]
        )
        evidence_factor = finding_evidence_factor(finding)
        support_factor = corroboration_factor(finding, evidence_factor)
        cve_factor = confidence_discount(finding.get("cve_confidences", []))
        module_weight = _MODULE_WEIGHTS.get(finding["module_name"], _DEFAULT_MODULE_WEIGHT)
        weighted = effective * evidence_factor * cve_factor * module_weight * support_factor
        scored.append(
            ScoredFinding(
                finding_id=finding["id"],
                title=finding["title"],
                severity=finding["severity"],
                module_name=finding["module_name"],
                effective_score=round(effective, 1),
                weighted_score=round(weighted, 2),
                evidence_factor=evidence_factor,
                corroboration_factor=support_factor,
                root_cause_key=_root_cause_key(finding),
            )
        )
    return scored


def compute_top_findings(
    findings: list[dict], *, max_results: int = 5
) -> tuple[ScoredFinding | None, list[ScoredFinding]]:
    # Zero-contribution informational rows belong in the report, but not in a
    # list titled "Top Contributing Findings."
    scored = [finding for finding in score_findings(findings) if finding.weighted_score > 0]
    if not scored:
        return None, []
    scored.sort(key=lambda finding: finding.weighted_score, reverse=True)
    return scored[0], scored[:max_results]


def compute_overall_risk_score(findings: list[dict]) -> float | None:
    if not findings:
        return None

    scored = score_findings(findings)
    contributing = [finding for finding in scored if finding.weighted_score > 0]
    if not contributing:
        return 0.0

    contributing.sort(key=lambda finding: finding.weighted_score, reverse=True)
    base = contributing[0]

    # Count independent, sufficiently verified root causes only. The primary
    # driver's root cause is already represented by Base and cannot add volume.
    additional_root_causes: set[str] = set()
    for finding in contributing[1:]:
        if finding.root_cause_key == base.root_cause_key:
            continue
        if finding.evidence_factor < _VOLUME_MIN_EVIDENCE_FACTOR:
            continue
        if finding.weighted_score < _VOLUME_WEIGHTED_SCORE_THRESHOLD:
            continue
        additional_root_causes.add(finding.root_cause_key)

    volume_adjustment = min(
        len(additional_root_causes) * _VOLUME_ADJUSTMENT_PER_ROOT_CAUSE,
        _VOLUME_ADJUSTMENT_CAP,
    )
    raw = base.weighted_score + volume_adjustment
    return round(max(_SCORE_MIN, min(_SCORE_MAX, raw)), 1)


def risk_score_provenance(findings: list[dict]) -> dict:
    """A stable, machine-readable explanation of the existing score formula."""
    scored = score_findings(findings)
    contributors = []
    for source, item in zip(findings, scored):
        contributors.append({
            "finding_id": item.finding_id,
            "title": item.title,
            "module_name": item.module_name,
            "severity": item.severity,
            "lifecycle": _normalized_choice(source.get("lifecycle")),
            "effective_score": item.effective_score,
            "weighted_score": item.weighted_score,
            "evidence_factor": item.evidence_factor,
            "corroboration_factor": item.corroboration_factor,
            "root_cause_key": item.root_cause_key,
            "contributes": item.weighted_score > 0,
        })
    contributors.sort(key=lambda value: (not value["contributes"], -value["weighted_score"], value["finding_id"]))
    return {
        "formula_version": "1",
        "overall_risk_score": compute_overall_risk_score(findings),
        "contributors": contributors,
        "inputs": {
            "volume_adjustment_per_root_cause": _VOLUME_ADJUSTMENT_PER_ROOT_CAUSE,
            "volume_adjustment_cap": _VOLUME_ADJUSTMENT_CAP,
            "score_min": _SCORE_MIN,
            "score_max": _SCORE_MAX,
        },
    }


class RiskEngineService:
    @staticmethod
    def compute_overall_risk_score(findings: list[dict]) -> float | None:
        return compute_overall_risk_score(findings)

    @staticmethod
    def compute_top_findings(
        findings: list[dict], *, max_results: int = 5
    ) -> tuple[ScoredFinding | None, list[ScoredFinding]]:
        return compute_top_findings(findings, max_results=max_results)

    @staticmethod
    def band_for_score(score: float) -> RiskBand:
        return band_for_score(score)


def findings_to_risk_engine_input(findings: list) -> list[dict]:
    """Convert Finding ORM objects while tolerating pre-migration models."""
    result = []
    for finding in findings:
        cve_cvss_scores = [
            float(link.cve.cvss_score) for link in finding.cve_links if link.cve.cvss_score is not None
        ]
        cve_confidences = [link.confidence for link in finding.cve_links]
        result.append(
            {
                "id": str(finding.id),
                "title": finding.title,
                "category": finding.category,
                "severity": finding.severity,
                "module_name": finding.module_name,
                "cvss_score": float(finding.cvss_score) if finding.cvss_score is not None else None,
                "cve_cvss_scores": cve_cvss_scores,
                "cve_confidences": cve_confidences,
                "confidence": getattr(finding, "confidence", None),
                "verification_status": getattr(finding, "verification_status", None),
                "finding_type": getattr(finding, "finding_type", None),
                "root_cause_key": getattr(finding, "root_cause_key", None),
                "corroborated_by": getattr(finding, "corroborated_by", None) or [],
            }
        )
    return result
