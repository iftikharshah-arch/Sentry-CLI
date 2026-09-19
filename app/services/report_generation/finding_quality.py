"""Report-time evidence assessment and conservative duplicate identification."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

_PLACEHOLDER_EVIDENCE = {
    "",
    "none",
    "n/a",
    "not available",
    "no evidence",
    "no evidence captured",
    "unknown",
}


def _text(value) -> str:
    return str(value or "").strip()


def _normalized(value) -> str:
    return re.sub(r"\s+", " ", _text(value)).casefold()


@dataclass(frozen=True)
class FindingQuality:
    evidence_status: str
    verification_status: str
    report_section: str
    verification_notes: str


def assess_finding(finding) -> FindingQuality:
    evidence = _normalized(getattr(finding, "evidence", None))
    stored_verification = _text(getattr(finding, "verification_status", None)).casefold()
    stored_confidence = _text(getattr(finding, "confidence", None)).casefold()

    if evidence in _PLACEHOLDER_EVIDENCE:
        return FindingQuality(
            evidence_status="missing",
            verification_status="requires_manual_verification",
            report_section="potential_vulnerabilities",
            verification_notes=(
                "No usable raw evidence was stored for this detection. It must not be "
                "presented as confirmed until evidence is collected or manually verified."
            ),
        )

    # Confidence describes evidence strength; it is not itself proof that
    # the detector reproduced the vulnerability. Only an explicit verified
    # state may enter the confirmed-vulnerability report section.
    if stored_verification in {"confirmed", "verified", "reproduced"}:
        return FindingQuality(
            evidence_status="captured",
            verification_status=stored_verification or "verified_by_detection_logic",
            report_section="confirmed_vulnerabilities",
            verification_notes="The report includes captured evidence and the detector's verification state.",
        )

    category = _text(getattr(finding, "category", None)).casefold()
    severity = _text(getattr(finding, "severity", None)).casefold()
    if severity == "info" or category in {
        "technology_detected",
        "robots_txt",
        "server_information",
    }:
        section = "informational_findings"
    else:
        section = "potential_vulnerabilities"

    return FindingQuality(
        evidence_status="captured",
        verification_status=stored_verification or "unverified",
        report_section=section,
        verification_notes="Evidence was captured, but confirmation was not recorded; review manually.",
    )


def duplicate_key(finding) -> tuple[str, ...]:
    """Collapse only materially identical records, never distinct locations."""
    evidence = _normalized(getattr(finding, "evidence", None))
    evidence_digest = hashlib.sha256(evidence.encode("utf-8")).hexdigest()
    return (
        _normalized(getattr(finding, "module_name", None)),
        _normalized(getattr(finding, "category", None)),
        _normalized(getattr(finding, "title", None)),
        _normalized(getattr(finding, "affected_url", None)),
        _normalized(getattr(finding, "parameter_name", None)),
        evidence_digest,
    )
