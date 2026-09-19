"""
Tests for app/services/cve_export/json_renderer.py.

Same mirroring convention/rationale as test_cve_export_data_assembler.py
-- json_renderer.py imports data_assembler.py, which imports
app.models.cve, which isn't importable here. render_json() itself is
just dataclasses.asdict() plus an envelope, so the mirror below is
exact and trivial to keep in sync.
"""

from dataclasses import asdict, dataclass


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


def _render_json(data: CVEExportData) -> dict:
    """Mirrors app/services/cve_export/json_renderer.py::render_json() exactly."""
    return {
        "export_version": "1.0",
        "generated_at": data.generated_at,
        "truncated": data.truncated,
        "disclosure": data.disclosure_text,
        "cves": [asdict(c) for c in data.cves],
    }


def _make_cve(**overrides) -> ExportedCVE:
    defaults = dict(
        cve_id="CVE-2024-12345",
        description="A test description",
        severity="critical",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N",
        cwe_ids=["CWE-89"],
        published_date="2024-01-01",
        last_modified_date="2024-02-01",
        vendor="acme",
        product="widget",
        epss_score=None,
        exploit_available=None,
        references=["https://example.com/a"],
        nvd_url="https://nvd.nist.gov/vuln/detail/CVE-2024-12345",
    )
    defaults.update(overrides)
    return ExportedCVE(**defaults)


class TestRenderJson:
    def test_envelope_has_expected_top_level_keys(self):
        data = CVEExportData(cves=[], generated_at="2026-08-02T00:00:00Z", disclosure_text="d", truncated=False)
        result = _render_json(data)
        assert set(result.keys()) == {"export_version", "generated_at", "truncated", "disclosure", "cves"}

    def test_generated_at_and_disclosure_pass_through_unchanged(self):
        data = CVEExportData(cves=[], generated_at="TIMESTAMP", disclosure_text="DISCLOSURE", truncated=False)
        result = _render_json(data)
        assert result["generated_at"] == "TIMESTAMP"
        assert result["disclosure"] == "DISCLOSURE"

    def test_truncated_flag_passes_through(self):
        data = CVEExportData(cves=[], generated_at="t", disclosure_text="d", truncated=True)
        assert _render_json(data)["truncated"] is True

    def test_each_cve_fully_serialized_as_dict(self):
        cve = _make_cve(cve_id="CVE-2024-99999", cwe_ids=["CWE-79", "CWE-89"])
        data = CVEExportData(cves=[cve], generated_at="t", disclosure_text="d", truncated=False)
        result = _render_json(data)
        assert len(result["cves"]) == 1
        assert result["cves"][0]["cve_id"] == "CVE-2024-99999"
        assert result["cves"][0]["cwe_ids"] == ["CWE-79", "CWE-89"]

    def test_null_epss_score_serializes_as_json_null_not_omitted_not_zero(self):
        cve = _make_cve(epss_score=None)
        data = CVEExportData(cves=[cve], generated_at="t", disclosure_text="d", truncated=False)
        result = _render_json(data)
        assert "epss_score" in result["cves"][0]  # key present, not omitted
        assert result["cves"][0]["epss_score"] is None  # and genuinely None, not 0

    def test_multiple_cves_all_present_in_order(self):
        cves = [_make_cve(cve_id="CVE-2024-0001"), _make_cve(cve_id="CVE-2024-0002")]
        data = CVEExportData(cves=cves, generated_at="t", disclosure_text="d", truncated=False)
        result = _render_json(data)
        assert [c["cve_id"] for c in result["cves"]] == ["CVE-2024-0001", "CVE-2024-0002"]

    def test_export_version_is_a_stable_literal(self):
        # Not "does it equal some arbitrary string" so much as "is this
        # a value a consumer could reasonably version-check against" --
        # guards against someone accidentally making this dynamic later.
        data = CVEExportData(cves=[], generated_at="t", disclosure_text="d", truncated=False)
        assert _render_json(data)["export_version"] == "1.0"
