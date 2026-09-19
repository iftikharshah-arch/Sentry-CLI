"""Correlate versioned fingerprints from prior scanners with known CVEs."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus, ScanContext, ScannerModule
from app.services.cve_intelligence.correlator import CVECorrelator
from app.services.cve_knowledge.severity import cvss_to_severity

MAX_FINDINGS_PER_COMPONENT = 5


def _components(context: ScanContext) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    technology_result = context.prior_results.get("technology_scanner")
    if technology_result:
        for item in technology_result.raw_data.get("technologies", []):
            eligible = item.get("cve_eligible", False)
            candidate_eligible = item.get("cve_candidate_eligible", False)
            if item.get("name") and item.get("version") and (eligible or candidate_eligible):
                collected.append({
                    **item,
                    "source_module": "technology_scanner",
                    "correlation_kind": "candidate" if candidate_eligible and not eligible else "version_match",
                })

    service_result = context.prior_results.get("service_scanner")
    if service_result:
        for item in service_result.raw_data.get("detected_technologies", []):
            if item.get("name") and item.get("version"):
                collected.append({**item, "source_module": "service_scanner", "confidence": "high"})

    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in collected:
        key = (str(item["name"]).strip().lower(), str(item["version"]).strip())
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def _published_sort_value(value: object) -> str:
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    return str(value or "")


def _match_record(match: Any, *, surfaced: bool) -> dict[str, Any]:
    return {
        "cve_id": match.cve_id,
        "description": match.description,
        "cvss_score": match.cvss_score,
        "published_date": _published_sort_value(match.published_date),
        "source": match.source,
        "confidence": str(match.confidence).lower(),
        "reportable": bool(match.reportable),
        "match_basis": match.match_basis,
        "surfaced": surfaced,
    }


class CVECorrelationScanner(ScannerModule):
    name = "cve_correlation_scanner"

    def __init__(self, correlator: Any | None = None) -> None:
        # No session is intentional for the standalone CLI. The backend's
        # existing ScanManager still constructs CVECorrelator(session), so its
        # write-through cache behavior is unchanged.
        self.correlator = correlator or CVECorrelator()

    async def run(self, context: ScanContext) -> ModuleResult:
        components = _components(context)
        if not components:
            return ModuleResult(
                module_name=self.name,
                status=ModuleStatus.SUCCESS,
                raw_data={"components": [], "matches": [], "finding_cap_per_component": MAX_FINDINGS_PER_COMPONENT},
                summary="No versioned components available for CVE correlation.",
            )

        findings: list[FindingCandidate] = []
        raw_components: list[dict[str, Any]] = []
        all_records: list[dict[str, Any]] = []

        for component in components:
            matches = await self.correlator.correlate(
                [{"name": component["name"], "version": component["version"]}],
                source_module=component["source_module"],
            )
            reportable = [match for match in matches if bool(match.reportable)]
            reportable.sort(
                key=lambda match: (float(match.cvss_score or -1), _published_sort_value(match.published_date)),
                reverse=True,
            )
            surfaced_ids = {id(match) for match in reportable[:MAX_FINDINGS_PER_COMPONENT]}

            component_records = []
            for match in matches:
                surfaced = id(match) in surfaced_ids
                record = _match_record(match, surfaced=surfaced)
                component_records.append(record)
                all_records.append({"product": component["name"], "version": component["version"], **record})
                if not surfaced:
                    continue

                severity = cvss_to_severity(match.cvss_score)
                if severity in {"unknown", "none"}:
                    severity = "info"
                detection_confidence = str(component.get("confidence") or "high").lower()
                is_candidate = component.get("correlation_kind") == "candidate"
                confidence = "high" if detection_confidence == "high" and str(match.confidence).upper() == "HIGH" else "medium"
                findings.append(FindingCandidate(
                    category="cve_correlation_candidate" if is_candidate else "known_vulnerable_component",
                    title=(f"{component['name']} {component['version']} candidate match for {match.cve_id}"
                           if is_candidate else f"{component['name']} {component['version']} matches {match.cve_id}"),
                    description=(
                        f"The detected {component['name']} version {component['version']} matches the affected "
                        f"version data for {match.cve_id}. "
                        + ("The product/version fingerprint is medium-confidence, so this is a manual-review candidate, not a confirmed component match. " if is_candidate else "This is a database version correlation, not a verified exploit. ")
                        + f"{match.description or ''}"
                    ).strip(),
                    severity=severity,
                    evidence=f"{component['name']} {component['version']}; {match.match_basis}",
                    cvss_score=match.cvss_score,
                    confidence=confidence,
                    verification_status="manual_review" if is_candidate else "confirmed_version_match",
                    finding_type="observation" if is_candidate else "known_vulnerability",
                    manual_verification_required=True,
                    detection_method="cve_database_version_correlation",
                    response_evidence={"cve_id": match.cve_id, "source": match.source},
                    root_cause_key=f"known_vulnerable_component:{str(component['name']).lower()}:{component['version']}",
                    lifecycle="candidate" if is_candidate else "likely",
                    rule_id="VULNSCAN-CVE-CANDIDATE" if is_candidate else "VULNSCAN-CVE-VERSION-MATCH",
                    rule_version="1",
                ))

            raw_components.append({
                "product": component["name"],
                "version": component["version"],
                "source_module": component["source_module"],
                "detection_confidence": component.get("confidence", "high"),
                "correlation_kind": component.get("correlation_kind", "version_match"),
                "considered_count": len(matches),
                "surfaced_count": len(surfaced_ids),
                "capped_count": max(0, len(reportable) - MAX_FINDINGS_PER_COMPONENT),
                "matches": component_records,
            })

        return ModuleResult(
            module_name=self.name,
            status=ModuleStatus.SUCCESS,
            raw_data={
                "components": raw_components,
                "matches": all_records,
                "finding_cap_per_component": MAX_FINDINGS_PER_COMPONENT,
            },
            summary=f"Correlated {len(components)} versioned component(s); surfaced {len(findings)} CVE finding(s).",
            findings=findings,
        )
