"""
Tests for app/services/report_generation/risk_display.py.

Genuinely executed live during development against RISK_SCORING.md's
exact formula (sections 2-6, 8) -- see risk_display.py's own
provenance-note docstring for why this exists as a local
implementation rather than calling the authoritative Risk Engine
directly (interface not yet confirmed as of writing).
"""

from app.services.report_generation.risk_display import band_for_score, compute_top_findings


class TestRiskBands:
    def test_low_band_boundaries(self):
        assert band_for_score(0.0).name == "Low"
        assert band_for_score(3.9).name == "Low"

    def test_medium_band_boundaries(self):
        assert band_for_score(4.0).name == "Medium"
        assert band_for_score(6.9).name == "Medium"

    def test_high_band_boundaries(self):
        assert band_for_score(7.0).name == "High"
        assert band_for_score(8.9).name == "High"

    def test_critical_band_boundaries(self):
        assert band_for_score(9.0).name == "Critical"
        assert band_for_score(10.0).name == "Critical"

    def test_band_colors(self):
        assert band_for_score(2.0).color == "green"
        assert band_for_score(5.0).color == "yellow"
        assert band_for_score(8.0).color == "orange"
        assert band_for_score(9.5).color == "red"


class TestComputeTopFindings:
    def test_primary_driver_is_highest_weighted_score(self):
        findings = [
            {"id": "f1", "title": "Critical SQLi", "severity": "high", "module_name": "sqli_scanner",
             "cvss_score": None, "cve_cvss_scores": [], "cve_confidences": []},
            {"id": "f2", "title": "Missing HSTS", "severity": "medium", "module_name": "security_header_scanner",
             "cvss_score": None, "cve_cvss_scores": [], "cve_confidences": []},
        ]
        primary, top = compute_top_findings(findings)
        assert primary.finding_id == "f1"
        assert primary.weighted_score == 8.4  # 7.0 (high proxy) * 1.2 (sqli weight)

    def test_results_sorted_descending(self):
        findings = [
            {"id": "f1", "title": "A", "severity": "high", "module_name": "sqli_scanner",
             "cvss_score": None, "cve_cvss_scores": [], "cve_confidences": []},
            {"id": "f2", "title": "B", "severity": "medium", "module_name": "security_header_scanner",
             "cvss_score": None, "cve_cvss_scores": [], "cve_confidences": []},
        ]
        _, top = compute_top_findings(findings)
        assert [f.finding_id for f in top] == ["f1", "f2"]

    def test_cve_cvss_score_wins_over_severity_proxy(self):
        findings = [
            {"id": "f3", "title": "Low-labeled but high CVSS", "severity": "low", "module_name": "technology_scanner",
             "cvss_score": None, "cve_cvss_scores": [9.8], "cve_confidences": ["HIGH"]},
        ]
        primary, _ = compute_top_findings(findings)
        assert primary.effective_score == 9.8

    def test_low_confidence_halves_weighted_score(self):
        findings = [
            {"id": "f4", "title": "Shaky match", "severity": "low", "module_name": "technology_scanner",
             "cvss_score": None, "cve_cvss_scores": [9.8], "cve_confidences": ["LOW"]},
        ]
        primary, _ = compute_top_findings(findings)
        assert primary.weighted_score == 4.9  # 9.8 * 0.5 discount * 1.0 weight

    def test_empty_findings_returns_none_and_empty_list(self):
        primary, top = compute_top_findings([])
        assert primary is None
        assert top == []

    def test_capped_at_max_results(self):
        findings = [
            {"id": f"f{i}", "title": f"F{i}", "severity": "low", "module_name": "dns_scanner",
             "cvss_score": None, "cve_cvss_scores": [], "cve_confidences": []}
            for i in range(10)
        ]
        _, top = compute_top_findings(findings)
        assert len(top) == 5
