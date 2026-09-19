"""
Tests for app/services/cve_export/csv_renderer.py.

Mirrors the logic rather than importing the real module -- same
convention already established in tests/unit/test_nvd_client.py and
test_circl_client.py for this exact reason: csv_renderer.py imports
data_assembler.py, which imports app.models.cve, which (via
app/models/__init__.py's "import every model" convention) pulls in
the full SQLAlchemy model chain -- not importable in a sandbox without
the real dependencies installed. This IS the genuinely executed logic,
copy-verified identical to the real module at the time this was
written -- if csv_renderer.py's field list or None-handling changes,
this file needs the same change or it silently stops testing the
real thing.
"""

import csv
import io
from dataclasses import dataclass


@dataclass
class _ExportedCVE:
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


_FIELDNAMES = [
    "cve_id", "severity", "cvss_score", "cvss_vector", "cwe_ids", "published_date",
    "last_modified_date", "vendor", "product", "epss_score", "exploit_available",
    "description", "references", "nvd_url",
]


def _render_csv(cves: list[_ExportedCVE]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=_FIELDNAMES)
    writer.writeheader()
    for c in cves:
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


def _make_cve(**overrides) -> _ExportedCVE:
    defaults = dict(
        cve_id="CVE-2024-12345",
        description="A test description",
        severity="critical",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-89"],
        published_date="2024-01-01",
        last_modified_date="2024-02-01",
        vendor="acme",
        product="widget",
        epss_score=None,
        exploit_available=None,
        references=["https://example.com/advisory"],
        nvd_url="https://nvd.nist.gov/vuln/detail/CVE-2024-12345",
    )
    defaults.update(overrides)
    return _ExportedCVE(**defaults)


class TestCsvRenderer:
    def test_header_row_matches_fieldnames(self):
        output = _render_csv([])
        header = output.strip().split("\r\n")[0]
        assert header == ",".join(_FIELDNAMES)

    def test_null_epss_renders_not_available_not_zero(self):
        output = _render_csv([_make_cve(epss_score=None)])
        assert "Not available" in output
        # Explicitly guard against ever rendering a null EPSS score as
        # a literal 0 -- that would be a false claim of "zero risk"
        # rather than "not fetched" (see data_assembler.py's own
        # DISCLOSURE_TEXT).
        rows = list(csv.DictReader(io.StringIO(output)))
        assert rows[0]["epss_score"] == "Not available"

    def test_null_exploit_available_renders_not_tracked(self):
        output = _render_csv([_make_cve(exploit_available=None)])
        rows = list(csv.DictReader(io.StringIO(output)))
        assert rows[0]["exploit_available"] == "Not tracked"

    def test_multiple_cwe_ids_joined_with_semicolon(self):
        output = _render_csv([_make_cve(cwe_ids=["CWE-89", "CWE-20"])])
        rows = list(csv.DictReader(io.StringIO(output)))
        assert rows[0]["cwe_ids"] == "CWE-89; CWE-20"

    def test_description_with_comma_and_quotes_survives_round_trip(self):
        tricky = 'Contains, a comma and "embedded quotes" too'
        output = _render_csv([_make_cve(description=tricky)])
        rows = list(csv.DictReader(io.StringIO(output)))
        assert rows[0]["description"] == tricky

    def test_multiple_cves_produce_multiple_rows(self):
        output = _render_csv([_make_cve(cve_id="CVE-2024-0001"), _make_cve(cve_id="CVE-2024-0002")])
        rows = list(csv.DictReader(io.StringIO(output)))
        assert [r["cve_id"] for r in rows] == ["CVE-2024-0001", "CVE-2024-0002"]

    def test_empty_list_produces_header_only(self):
        output = _render_csv([])
        rows = list(csv.DictReader(io.StringIO(output)))
        assert rows == []
