"""
JSON report renderer -- REPORT_SPECIFICATION.md section 2. Builds
the exact structure from the spec, field-for-field, from
AssembledReportData (see data_assembler.py) -- "a structured,
self-contained document ... readable on its own outside the
application."
"""

from datetime import datetime, timezone

from app.services.report_generation.data_assembler import AssembledReportData
from app.services.report_generation.risk_display import compute_top_findings
from app.services.report_generation.score_provenance import score_provenance

_DISCLOSURE_TEXT = (
    "Findings in this report represent what the scanner observed at the time of the scan, "
    "not an absolute guarantee -- network conditions, DNS behavior, and target-side changes "
    "can affect what a scan detects. SQL injection and XSS findings are heuristic indicators, "
    "not exhaustive vulnerability confirmations; each should be manually verified before acting "
    "on it. This tool is for authorized defensive security assessment only."
)


def render_json(data: AssembledReportData) -> dict:
    return {
        "report_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan": {
            "id": str(data.scan.id),
            "name": getattr(data.scan, "name", None),
            "status": data.scan.status,
            "started_at": data.scan.started_at.isoformat() if data.scan.started_at else None,
            "completed_at": data.scan.completed_at.isoformat() if data.scan.completed_at else None,
            "duration_seconds": data.duration_seconds,
        },
        "target": {
            "value": data.target_value,
            "type": data.target_type,
            "resolved_ip": data.resolved_ip,
        },
        "modules": [
            {"name": m["name"], "status": m["status"], "summary": m["summary"]} for m in data.module_statuses
        ],
        "scan_coverage": data.scan_coverage,
        "ports": data.ports,
        "services": data.services,
        "technologies": data.technologies,
        "findings": [
            {
                "id": f["id"], "module": f["module"], "category": f["category"], "title": f["title"],
                "description": f["description"], "severity": f["severity"],
                **_score_details_for(f),
                "evidence": f["evidence"],
                "evidence_status": f["evidence_status"],
                "detection_method": f["detection_method"],
                "affected_url": f["affected_url"],
                "parameter_name": f["parameter_name"],
                "confidence": f["confidence"],
                "verification_status": f["verification_status"],
                "finding_type": f["finding_type"],
                "manual_verification_required": f["manual_verification_required"],
                "verification_notes": f["verification_notes"],
                "report_section": f["report_section"],
                "request_evidence": f["request_evidence"],
                "response_evidence": f["response_evidence"],
                "cves": [
                    {"cve_id": c["cve_id"], "cvss_score": c["cvss_score"], "confidence": c["confidence"]}
                    for c in f["cves"]
                ],
            }
            for f in data.all_findings_flat
        ],
        "risk": {
            "overall_score": data.risk_overall_score,
            "band": data.risk_band,
            "primary_driver": data.risk_primary_driver,
            "top_contributing_findings": data.risk_top_findings,
        },
        "recommendations": data.recommendations,
        "appendix": {"raw_module_data": data.raw_module_data},
        "disclosure": _DISCLOSURE_TEXT,
    }


def _score_details_for(finding: dict) -> dict:
    cve_scores = [c["cvss_score"] for c in finding["cves"] if c["cvss_score"] is not None]
    detail = score_provenance(
        {
            "id": finding["id"],
            "title": finding["title"],
            "category": finding["category"],
            "severity": finding["severity"],
            "module_name": finding["module"],
            "cvss_score": finding["cvss_score"],
            "cve_cvss_scores": cve_scores,
            "cve_confidences": [c["confidence"] for c in finding["cves"]],
            "confidence": finding.get("confidence"),
            "verification_status": finding.get("verification_status"),
            "finding_type": finding.get("finding_type"),
        }
    )
    return {
        "effective_score": detail.risk_contribution_score,
        "base_score": detail.base_score,
        "risk_contribution_score": detail.risk_contribution_score,
        "evidence_factor": detail.evidence_factor,
        "score_source": detail.score_source,
    }


def _effective_score_for(finding: dict, data: AssembledReportData) -> float | None:
    """
    Per-finding effective_score for the JSON output -- looked up from
    risk_top_findings/risk_primary_driver if this finding happens to be
    one of those (already computed there), otherwise recomputed inline
    via the same risk_display formula. Every finding gets a value in
    the JSON spec's example, not just the top 5.
    """
    if data.risk_primary_driver and data.risk_primary_driver["finding_id"] == finding["id"]:
        return data.risk_primary_driver["effective_score"]
    for top in data.risk_top_findings:
        if top["finding_id"] == finding["id"]:
            return top["effective_score"]

    cve_scores = [c["cvss_score"] for c in finding["cves"] if c["cvss_score"] is not None]
    cve_confidences = [c["confidence"] for c in finding["cves"]]
    _, scored = compute_top_findings(
        [{
            "id": finding["id"], "title": finding["title"], "severity": finding["severity"],
            "module_name": finding["module"], "cvss_score": finding["cvss_score"],
            "cve_cvss_scores": cve_scores, "cve_confidences": cve_confidences,
        }],
        max_results=1,
    )
    return scored[0].effective_score if scored else None
