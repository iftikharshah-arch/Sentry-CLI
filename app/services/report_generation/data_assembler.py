"""
Report data assembler -- REPORT_SPECIFICATION.md's core requirement:
"Both formats are generated from the same underlying data." This
module builds ONE normalized dict from the DB; json_renderer.py and
pdf_renderer.py both consume it, so PDF/JSON content can never
silently diverge from each other.

Port/service/technology extraction reuses the exact same logic as
GET /scans/{id} (ADR-0019, app/api/v1/scans.py's
_extract_ports_services_technologies) -- duplicated here rather than
imported from the API layer, since ARCHITECTURE.md's dependency rule
is one-directional (API depends on Service, not the reverse); a
service module importing from app/api/ would invert that. If this
duplication drifts, it's a maintenance smell worth revisiting, not a
correctness risk today (both copies implement the same DB read).
"""

from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan import Scan
from app.services.report_generation.finding_quality import assess_finding, duplicate_key
from app.services.report_generation.finding_catalog import get_catalog_entry
from app.services.report_generation.recommendations import render_for_finding
from app.services.report_generation.risk_display import band_for_score, compute_top_findings
from app.services.risk_scoring.calculator import findings_to_risk_engine_input


@dataclass
class AssembledReportData:
    scan: Scan
    target_value: str
    target_type: str
    resolved_ip: str | None
    initiating_username: str
    ports: list[dict]
    services: list[dict]
    technologies: list[dict]
    findings_by_severity: dict[str, list[dict]]  # keys: critical, high, medium, low, info -- always all 5 present
    all_findings_flat: list[dict]
    cves: list[dict]  # each: cve_id, description, cvss_score, source, confidence, linked_finding_titles
    recommendations: list[dict]  # finding_id, text
    risk_overall_score: float | None
    risk_band: str | None
    risk_band_color: str | None
    risk_primary_driver: dict | None
    risk_top_findings: list[dict]
    raw_module_data: dict[str, dict]
    module_statuses: list[dict]
    duration_seconds: int | None
    scan_coverage: dict


_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


async def assemble(session: AsyncSession, scan_id) -> AssembledReportData | None:
    from app.repositories.scan_repository import ScanRepository

    scan = await ScanRepository(session).get_with_detail(scan_id)
    if scan is None:
        return None

    modules_by_name = {m.module_name: m for m in scan.modules}

    ports, services, technologies = _extract_ports_services_technologies(modules_by_name)

    findings_by_severity: dict[str, list[dict]] = {s: [] for s in _SEVERITY_ORDER}
    all_findings_flat: list[dict] = []
    cves_by_id: dict[str, dict] = {}
    recommendations: list[dict] = []

    seen_finding_keys: set[tuple[str, ...]] = set()
    unique_findings = []
    for f in scan.findings:
        key = duplicate_key(f)
        if key in seen_finding_keys:
            continue
        seen_finding_keys.add(key)
        quality = assess_finding(f)
        unique_findings.append(f)

        cve_entries = [
            {"cve_id": link.cve.cve_id, "cvss_score": float(link.cve.cvss_score) if link.cve.cvss_score else None,
             "confidence": link.confidence, "description": link.cve.description}
            for link in f.cve_links
        ]

        finding_dict = {
            "id": str(f.id), "module": f.module_name, "category": f.category, "title": f.title,
            "description": f.description, "severity": f.severity,
            "cvss_score": float(f.cvss_score) if f.cvss_score is not None else None,
            "evidence": f.evidence,
            "evidence_status": quality.evidence_status,
            "confidence": getattr(f, "confidence", None),
            "verification_status": quality.verification_status,
            "finding_type": getattr(f, "finding_type", None),
            "manual_verification_required": getattr(f, "manual_verification_required", True),
            "report_section": quality.report_section,
            "verification_notes": quality.verification_notes,
            "affected_url": getattr(f, "affected_url", None),
            "parameter_name": getattr(f, "parameter_name", None),
            "detection_method": getattr(f, "detection_method", None) or f.module_name,
            "request_evidence": getattr(f, "request_evidence", None),
            "response_evidence": getattr(f, "response_evidence", None),
            "cves": cve_entries,
            "catalog": get_catalog_entry(f.category).to_dict(),
        }
        findings_by_severity.setdefault(f.severity, []).append(finding_dict)
        all_findings_flat.append(finding_dict)

        for cve in cve_entries:
            existing = cves_by_id.get(cve["cve_id"])
            if existing is None:
                cves_by_id[cve["cve_id"]] = {
                    "cve_id": cve["cve_id"], "description": cve["description"], "cvss_score": cve["cvss_score"],
                    "confidence": cve["confidence"], "linked_finding_titles": [f.title],
                }
            else:
                existing["linked_finding_titles"].append(f.title)

        recommendations.append(
            render_for_finding(str(f.id), f.category, _recommendation_context(f)).__dict__
        )

    risk_engine_input = findings_to_risk_engine_input(unique_findings)
    primary_driver, top_findings = compute_top_findings(risk_engine_input)

    # RISK_SCORING.md section 5, step 4 / API_CONTRACTS.md: overall_risk_score
    # is read directly from the scans table (authoritative, persisted once at
    # completion) -- never recomputed here. See risk_display.py's provenance
    # note for why the primary_driver/top_findings above are a LOCAL
    # reimplementation instead.
    overall_score = float(scan.overall_risk_score) if scan.overall_risk_score is not None else None
    band = band_for_score(overall_score) if overall_score is not None else None

    duration_seconds = None
    if scan.started_at and scan.completed_at:
        duration_seconds = int((scan.completed_at - scan.started_at).total_seconds())

    return AssembledReportData(
        scan=scan,
        target_value=scan.target.value,
        target_type=scan.target.target_type,
        resolved_ip=_resolved_ip_from_dns_module(modules_by_name),
        initiating_username="",  # filled in by the caller, which has the User row (see service.py)
        ports=ports, services=services, technologies=technologies,
        findings_by_severity=findings_by_severity, all_findings_flat=all_findings_flat,
        cves=list(cves_by_id.values()), recommendations=recommendations,
        risk_overall_score=overall_score,
        risk_band=band.name if band else None,
        risk_band_color=band.color if band else None,
        risk_primary_driver=_scored_finding_to_dict(primary_driver, all_findings_flat),
        risk_top_findings=[_scored_finding_to_dict(f, all_findings_flat) for f in top_findings],
        raw_module_data={m.module_name: (m.raw_data or {}) for m in scan.modules},
        module_statuses=[
            {"name": m.module_name, "status": m.status, "summary": m.summary, "error_message": m.error_message}
            for m in scan.modules
        ],
        duration_seconds=duration_seconds,
        scan_coverage=_build_scan_coverage(modules_by_name),
    )


def _build_scan_coverage(modules_by_name: dict) -> dict:
    statuses = [str(module.status).upper() for module in modules_by_name.values()]
    port_data = (modules_by_name.get("port_scanner").raw_data or {}) if modules_by_name.get("port_scanner") else {}
    return {
        "modules_total": len(statuses),
        "modules_completed": sum(status in {"COMPLETED", "SUCCESS"} for status in statuses),
        "modules_failed": sum(status in {"FAILED", "FAILURE"} for status in statuses),
        "modules_skipped": sum(status == "SKIPPED" for status in statuses),
        "ports_scanned_tcp": len(port_data.get("scanned_ports", [])),
        "ports_scanned_udp": len(port_data.get("udp_scanned_ports", [])),
        "port_scan_mode": port_data.get("port_scan_mode", "standard"),
        "authentication_scope": "unauthenticated_only",
        "limitations": [
            "Results describe only the configured modules and target surface reachable during this scan.",
            "Timeouts, filtering, rate limiting, and target-side changes can reduce observable coverage.",
            "Authenticated application areas were not tested.",
        ],
    }


def _recommendation_context(finding) -> dict[str, str]:
    """
    Best-effort context extraction for template placeholders --
    REPORT_SPECIFICATION.md section 11's templates reference fields
    (header_name, technology_name, parameter, endpoint, path, etc.)
    that aren't uniformly present on every Finding row as named
    columns; this pulls what it can from evidence/description/title,
    falling back to empty string for anything unavailable (the
    recommendations module already falls back to the generic template
    on a missing placeholder, so an incomplete context here degrades
    gracefully rather than crashing).
    """
    # outdated_technology titles are built by the CVE engine as
    # "{technology_name} {technology_version} -- {cve_id}" (see
    # orchestrator.py _persist_cve_findings) -- parse both name and
    # version out of that exact format rather than leaving
    # detected_version permanently empty (an earlier version of this
    # function did that; caught in self-review before shipping).
    technology_name = ""
    detected_version = ""
    if finding.category == "outdated_technology" and " -- " in finding.title:
        tech_part = finding.title.split(" -- ")[0].strip()
        tech_tokens = tech_part.rsplit(" ", 1)
        if len(tech_tokens) == 2:
            technology_name, detected_version = tech_tokens
        else:
            technology_name = tech_part

    return {
        "header_name": finding.title.replace("Missing ", "").split(" header")[0] if "Missing" in finding.title else "",
        "risk_description": "a class of common web vulnerabilities",
        "technology_name": technology_name,
        "detected_version": detected_version,
        "cve_id": finding.title.split(" -- ")[-1] if " -- " in finding.title else "",
        "parameter": "",
        "endpoint": "",
        "path": finding.evidence.split(" ")[1] if finding.evidence and finding.category == "exposed_sensitive_file" else "",
        # weak_tls_protocol titles are "Weak TLS protocol version in use: {protocol}"
        # (tls_scanner.py) -- same fix as detected_version above, was
        # previously always empty.
        "protocol": finding.title.split(": ")[-1] if finding.category == "weak_tls_protocol" and ":" in finding.title else "",
        "methods": finding.title.split(": ")[-1] if ":" in finding.title else "",
    }


def _scored_finding_to_dict(scored_finding, all_findings_flat: list[dict]) -> dict | None:
    if scored_finding is None:
        return None
    return {
        "finding_id": scored_finding.finding_id, "title": scored_finding.title,
        # effective_score remains as a compatibility alias, but now means the
        # evidence-adjusted contribution displayed by older clients.
        "effective_score": scored_finding.weighted_score,
        "base_score": scored_finding.effective_score,
        "risk_contribution_score": scored_finding.weighted_score,
        "evidence_factor": scored_finding.evidence_factor,
        "corroboration_factor": scored_finding.corroboration_factor,
    }


def _resolved_ip_from_dns_module(modules_by_name: dict) -> str | None:
    dns_module = modules_by_name.get("dns_scanner")
    if dns_module is None or not dns_module.raw_data:
        return None
    records = dns_module.raw_data.get("records", {})
    a_records = records.get("A", [])
    return a_records[0] if a_records else None


def _extract_ports_services_technologies(modules_by_name: dict) -> tuple[list[dict], list[dict], list[dict]]:
    """Mirrors app/api/v1/scans.py's _extract_ports_services_technologies exactly -- see module docstring."""
    port_module = modules_by_name.get("port_scanner")
    tcp_results: list[dict] = []
    if port_module is not None and port_module.raw_data:
        tcp_results = port_module.raw_data.get("tcp_results", [])

    service_module = modules_by_name.get("service_scanner")
    services_by_port: dict = {}
    if service_module is not None and service_module.raw_data:
        services_by_port = service_module.raw_data.get("services", {})

    ports = [
        {
            "port": result["port"],
            "protocol": "tcp",
            # A null service is preferable to presenting a conventional
            # port-number mapping as protocol evidence.
            "service": services_by_port.get(str(result["port"]), {}).get("detected_name"),
            "state": result.get("verification_status", result.get("state", "unknown")),
            "confidence": result.get("transport_confidence"),
            "verification_method": result.get("verification_method", "repeated_tcp_connect"),
            "attempts": len(result.get("attempts", [])),
            "application_protocol_confirmed": (
                services_by_port.get(str(result["port"]), {}).get("verification_status") == "confirmed"
            ),
            "application_verification": services_by_port.get(str(result["port"]), {}).get("verification_evidence"),
        }
        for result in tcp_results
        if result.get("state") != "closed"
    ]
    services = [
        {
            "port": int(port_str),
            "service": entry["detected_name"],
            "version": entry.get("detected_version"),
        }
        for port_str, entry in services_by_port.items()
        if entry.get("detected_name")
    ]

    technologies = []
    tech_module = modules_by_name.get("technology_scanner")
    if tech_module is not None and tech_module.raw_data:
        for t in tech_module.raw_data.get("technologies", []):
            technologies.append({"name": t["name"], "version": t.get("version"), "category": t.get("category", "unknown")})

    return ports, services, technologies
