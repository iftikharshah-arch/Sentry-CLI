"""
Tests for app/services/cve_export/data_assembler.py.

Same mirroring convention as test_cve_export_csv.py and
test_nvd_client.py, for the same reason: data_assembler.py does
`from app.models.cve import CVE` for a type hint, which triggers
app/models/__init__.py's "import every model" convention and pulls in
the full SQLAlchemy chain -- not importable in this sandbox.

Investigated an alternative before choosing this: stubbing
sys.modules['app.models']/['app.models.cve'] with fake modules DOES
let the real data_assembler.py import successfully (verified during
development). Deliberately not used here -- that stub mutates global
interpreter state (sys.modules), and this project's test suite has no
existing convention for scoping/reverting that safely across a full
pytest run with many test files; a stub left behind could silently
change what a *different* test file's "app.models.cve" import
resolves to. The mirroring approach below is slower to write but
can't leak across files. If this project later adopts a proper
sys.modules-stubbing fixture (module-scoped, with guaranteed
teardown), this file is a reasonable first candidate to convert.

Unlike the CSV renderer tests, this file DOES import one real,
production module: app.services.cve_knowledge.severity. That module
has zero dependencies beyond the stdlib (confirmed by reading it --
no sqlalchemy, no pydantic, nothing), so cvss_to_severity() here is
the actual function, not a copy -- only assemble()'s own glue logic
(field extraction, isoformat conversion, reference-list flattening)
is mirrored.
"""

from dataclasses import dataclass
from datetime import date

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
    truncated: bool


class _FakeCVERow:
    """Stands in for the real SQLAlchemy CVE model -- assemble() only
    ever reads attributes off it (duck typing), never isinstance-checks
    or calls a method specific to the ORM class, so a plain object with
    the same attribute names is a faithful stand-in."""

    def __init__(self, **kwargs):
        defaults = dict(
            cve_id="CVE-2024-12345",
            description="A test description",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N",
            cwe_ids=["CWE-89"],
            published_date=date(2024, 1, 1),
            last_modified_date=date(2024, 2, 1),
            vendor="acme",
            product="widget",
            epss_score=None,
            exploit_available=None,
            references=[{"url": "https://example.com/a", "source": "nvd", "tags": []}],
        )
        defaults.update(kwargs)
        for k, v in defaults.items():
            setattr(self, k, v)


def _assemble(cve_rows, *, truncated: bool) -> CVEExportData:
    """Mirrors app/services/cve_export/data_assembler.py::assemble()
    exactly -- see that function if this drifts."""
    from datetime import datetime, timezone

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


class TestAssemble:
    def test_maps_cvss_score_to_correct_severity(self):
        result = _assemble([_FakeCVERow(cvss_score=9.8)], truncated=False)
        assert result.cves[0].severity == "critical"

    def test_null_cvss_score_maps_to_unknown_severity_not_a_crash(self):
        result = _assemble([_FakeCVERow(cvss_score=None)], truncated=False)
        assert result.cves[0].severity == "unknown"
        assert result.cves[0].cvss_score is None

    def test_published_date_converted_to_isoformat_string(self):
        result = _assemble([_FakeCVERow(published_date=date(2024, 3, 15))], truncated=False)
        assert result.cves[0].published_date == "2024-03-15"

    def test_null_published_date_stays_none_not_empty_string(self):
        result = _assemble([_FakeCVERow(published_date=None)], truncated=False)
        assert result.cves[0].published_date is None

    def test_references_extracts_url_only_and_skips_entries_without_one(self):
        row = _FakeCVERow(
            references=[
                {"url": "https://a.example.com", "source": "nvd"},
                {"source": "nvd"},  # no url -- must be dropped, not produce a None entry
                {"url": "https://b.example.com", "source": "vendor"},
            ]
        )
        result = _assemble([row], truncated=False)
        assert result.cves[0].references == ["https://a.example.com", "https://b.example.com"]

    def test_null_references_produces_empty_list_not_a_crash(self):
        result = _assemble([_FakeCVERow(references=None)], truncated=False)
        assert result.cves[0].references == []

    def test_null_cwe_ids_produces_empty_list(self):
        result = _assemble([_FakeCVERow(cwe_ids=None)], truncated=False)
        assert result.cves[0].cwe_ids == []

    def test_nvd_url_constructed_from_cve_id(self):
        result = _assemble([_FakeCVERow(cve_id="CVE-2023-99999")], truncated=False)
        assert result.cves[0].nvd_url == "https://nvd.nist.gov/vuln/detail/CVE-2023-99999"

    def test_epss_score_none_stays_none_not_zero(self):
        # Regression guard for the exact bug class this project has
        # been careful about elsewhere (EPSS null != EPSS zero) --
        # see DISCLOSURE_TEXT and csv_renderer.py's identical concern.
        result = _assemble([_FakeCVERow(epss_score=None)], truncated=False)
        assert result.cves[0].epss_score is None

    def test_epss_score_present_converted_to_float(self):
        result = _assemble([_FakeCVERow(epss_score=0.42)], truncated=False)
        assert result.cves[0].epss_score == 0.42
        assert isinstance(result.cves[0].epss_score, float)

    def test_truncated_flag_passed_through(self):
        assert _assemble([_FakeCVERow()], truncated=True).truncated is True
        assert _assemble([_FakeCVERow()], truncated=False).truncated is False

    def test_disclosure_text_present_and_non_empty(self):
        result = _assemble([_FakeCVERow()], truncated=False)
        assert result.disclosure_text
        assert "EPSS" in result.disclosure_text  # the specific caveat this text exists to carry

    def test_empty_row_list_produces_empty_cves_list(self):
        result = _assemble([], truncated=False)
        assert result.cves == []

    def test_multiple_rows_preserve_order(self):
        rows = [_FakeCVERow(cve_id="CVE-2024-0001"), _FakeCVERow(cve_id="CVE-2024-0002")]
        result = _assemble(rows, truncated=False)
        assert [c.cve_id for c in result.cves] == ["CVE-2024-0001", "CVE-2024-0002"]
