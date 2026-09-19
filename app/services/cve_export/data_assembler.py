"""
CVE export data assembler (Claude D, CVE Export).

Same discipline as report_generation/data_assembler.py: ONE normalized
structure built from the DB, consumed identically by every renderer
(pdf/html/json/csv) below, so the four formats can never silently
diverge from each other. Doesn't import from report_generation --
scan reports and CVE exports describe different entities (a scan's
findings vs. a set of CVEs looked up independently of any scan) and
forcing a shared data shape between them would couple two things that
only coincidentally both end up as PDFs.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from app.models.cve import CVE
from app.services.cve_knowledge.severity import cvss_to_severity

DISCLOSURE_TEXT = (
    "CVE data is sourced from the National Vulnerability Database (NVD) and cached "
    "locally by this deployment; it may not reflect the very latest NVD revision for "
    "every field. EPSS and exploit-availability fields are not populated in this "
    "release -- see docs/CVE_KNOWLEDGE_CENTER.md section 2a -- and are exported as "
    "'Not available' rather than omitted, so their absence is visible in the exported "
    "document itself, not just in-app."
)


@dataclass
class ExportedCVE:
    cve_id: str
    description: str
    severity: str
    cvss_score: float | None
    cvss_vector: str | None
    cwe_ids: list[str]
    published_date: str | None
    last_modified_date: str | None
    vendor: str | None
    product: str | None
    epss_score: float | None
    exploit_available: bool | None
    references: list[str]
    nvd_url: str


@dataclass
class CVEExportData:
    cves: list[ExportedCVE]
    generated_at: str
    disclosure_text: str
    truncated: bool  # see service.py's _MAX_EXPORT_CVES


def assemble(cve_rows: list[CVE], *, truncated: bool) -> CVEExportData:
    exported = [
        ExportedCVE(
            cve_id=c.cve_id,
            description=c.description,
            severity=cvss_to_severity(float(c.cvss_score) if c.cvss_score is not None else None),
            cvss_score=float(c.cvss_score) if c.cvss_score is not None else None,
            cvss_vector=c.cvss_vector,
            cwe_ids=c.cwe_ids or [],
            published_date=c.published_date.isoformat() if c.published_date else None,
            last_modified_date=c.last_modified_date.isoformat() if c.last_modified_date else None,
            vendor=c.vendor,
            product=c.product,
            epss_score=float(c.epss_score) if c.epss_score is not None else None,
            exploit_available=c.exploit_available,
            references=[r.get("url") for r in (c.references or []) if r.get("url")],
            nvd_url=f"https://nvd.nist.gov/vuln/detail/{c.cve_id}",
        )
        for c in cve_rows
    ]
    return CVEExportData(
        cves=exported,
        generated_at=datetime.now(timezone.utc).isoformat(),
        disclosure_text=DISCLOSURE_TEXT,
        truncated=truncated,
    )
