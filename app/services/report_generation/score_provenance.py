"""Explain report scores without presenting severity proxies as CVSS values."""

from __future__ import annotations

from dataclasses import dataclass

from app.services.risk_scoring.calculator import score_findings


@dataclass(frozen=True)
class ScoreProvenance:
    base_score: float
    risk_contribution_score: float
    evidence_factor: float
    score_source: str


def score_provenance(finding: dict) -> ScoreProvenance:
    scored = score_findings([finding])[0]
    linked_scores = finding.get("cve_cvss_scores") or []
    finding_cvss = finding.get("cvss_score")

    if linked_scores and max(linked_scores) >= scored.effective_score:
        source = "linked_cve_cvss"
    elif finding_cvss is not None and finding_cvss >= scored.effective_score:
        source = "finding_cvss"
    else:
        source = "severity_proxy_not_cvss"

    return ScoreProvenance(
        base_score=scored.effective_score,
        risk_contribution_score=scored.weighted_score,
        evidence_factor=scored.evidence_factor,
        score_source=source,
    )
