"""Final CLI result normalization: deduplication followed by secret redaction."""

import re
from dataclasses import replace

from app.cli.models import CLIScanResult
from app.core.redaction import redact
from app.engine.finding_dedup import deduplicate_module_results
from app.engine.scanners.base import FindingLocation
from app.services.risk_scoring.calculator import compute_overall_risk_score, risk_score_provenance


def prepare_result(result: CLIScanResult) -> CLIScanResult:
    modules = deduplicate_module_results(result.module_results)
    for module in modules:
        module.raw_data = redact(module.raw_data)
        if module.error_message:
            module.error_message = redact(module.error_message)
        for finding in module.findings:
            # Older scanners predate the public-readiness contract. Normalize
            # at the sole report boundary so every serialized finding has a
            # stable rule identity, lifecycle, and non-null location without
            # forcing a risky one-pass rewrite of every scanner.
            slug = re.sub(r"[^A-Z0-9]+", "-", finding.category.upper()).strip("-") or "UNKNOWN"
            finding.rule_id = finding.rule_id or f"VULNSCAN-{module.module_name.upper()}-{slug}"
            finding.rule_version = finding.rule_version or "1"
            if finding.lifecycle is None:
                verification = str(finding.verification_status or "").lower()
                if verification in {"unverified", "informational", "observed"}:
                    finding.lifecycle = "observation"
                elif verification in {"manual_review", "possible", "potential"}:
                    finding.lifecycle = "candidate"
                elif verification.startswith("confirmed") or verification == "verified":
                    finding.lifecycle = "confirmed"
                else:
                    finding.lifecycle = "likely"
            if finding.location is None:
                if finding.affected_url:
                    finding.location = FindingLocation(kind="url", value=finding.affected_url)
                elif module.module_name == "email_security_scanner":
                    dns_name = str(module.raw_data.get("policy_domain") or result.target_value)
                    finding.location = FindingLocation(kind="dns", value=dns_name)
                else:
                    finding.location = FindingLocation(kind="host_port", value=result.resolved_ip)
            finding.description = redact(finding.description)
            finding.evidence = redact(finding.evidence) if finding.evidence else None
            finding.request_evidence = redact(finding.request_evidence)
            finding.response_evidence = redact(finding.response_evidence)
            finding.corroborated_by = redact(finding.corroborated_by)
    risk_input = []
    for module in modules:
        for index, finding in enumerate(module.findings):
            risk_input.append({
                "id": f"{module.module_name}:{index}",
                "title": finding.title,
                "category": finding.category,
                "severity": finding.severity,
                "module_name": module.module_name,
                "cvss_score": finding.cvss_score,
                "cve_cvss_scores": [],
                "cve_confidences": [],
                "confidence": finding.confidence,
                "verification_status": finding.verification_status,
                "finding_type": finding.finding_type,
                "root_cause_key": finding.root_cause_key,
                "corroborated_by": finding.corroborated_by,
                "lifecycle": finding.lifecycle,
            })
    return replace(
        result,
        module_results=modules,
        overall_risk_score=compute_overall_risk_score(risk_input),
        risk_score_provenance=risk_score_provenance(risk_input),
    )
