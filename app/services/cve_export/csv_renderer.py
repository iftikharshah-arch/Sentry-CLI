"""
CSV CVE export renderer.

Flat, one-row-per-CVE -- list fields (cwe_ids, references) joined with
"; " rather than nested, since CSV has no native way to represent a
list in a cell and this project has no existing CSV-export convention
elsewhere to match (this is the first CSV export in the codebase).
EPSS/exploit_available render as the literal string "Not available" /
"Not tracked", matching the frontend's display convention exactly
(types/cveKnowledge.ts's EpssDisplay component) rather than an empty
cell a spreadsheet tool might read as zero.
"""

import csv
import io

from app.services.cve_export.data_assembler import CVEExportData

_FIELDNAMES = [
    "cve_id",
    "severity",
    "cvss_score",
    "cvss_vector",
    "cwe_ids",
    "published_date",
    "last_modified_date",
    "vendor",
    "product",
    "epss_score",
    "exploit_available",
    "description",
    "references",
    "nvd_url",
]


def render_csv(data: CVEExportData) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=_FIELDNAMES)
    writer.writeheader()
    for c in data.cves:
        writer.writerow(
            {
                "cve_id": c.cve_id,
                "severity": c.severity,
                "cvss_score": c.cvss_score if c.cvss_score is not None else "",
                "cvss_vector": c.cvss_vector or "",
                "cwe_ids": "; ".join(c.cwe_ids),
                "published_date": c.published_date or "",
                "last_modified_date": c.last_modified_date or "",
                "vendor": c.vendor or "",
                "product": c.product or "",
                "epss_score": "Not available" if c.epss_score is None else c.epss_score,
                "exploit_available": "Not tracked" if c.exploit_available is None else c.exploit_available,
                "description": c.description,
                "references": "; ".join(c.references),
                "nvd_url": c.nvd_url,
            }
        )
    return buffer.getvalue()
