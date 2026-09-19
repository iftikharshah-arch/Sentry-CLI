"""
Tests for app/services/cve_knowledge/severity.py.

Unlike nvd_client.py, this module has no pydantic Settings dependency
-- it genuinely imports and runs in this sandbox (confirmed via direct
execution during development, not just read). See that module's own
docstring for why these bands are deliberately NOT the same table as
risk_scoring/calculator.py's _SEVERITY_PROXY.
"""

from app.services.cve_knowledge.severity import cvss_to_severity


class TestCvssToSeverity:
    def test_none_score_is_unknown(self):
        assert cvss_to_severity(None) == "unknown"

    def test_zero_is_none_severity(self):
        assert cvss_to_severity(0.0) == "none"

    def test_low_band(self):
        assert cvss_to_severity(0.1) == "low"
        assert cvss_to_severity(3.9) == "low"

    def test_medium_band(self):
        assert cvss_to_severity(4.0) == "medium"
        assert cvss_to_severity(6.9) == "medium"

    def test_high_band(self):
        assert cvss_to_severity(7.0) == "high"
        assert cvss_to_severity(8.9) == "high"

    def test_critical_band(self):
        assert cvss_to_severity(9.0) == "critical"
        assert cvss_to_severity(10.0) == "critical"

    def test_boundary_values_match_nvd_official_breakpoints(self):
        # NVD's own published breakpoints (not this project's internal
        # risk_scoring proxy) -- 3.9/4.0, 6.9/7.0, 8.9/9.0 are the
        # exact edges, checked on both sides of each.
        assert cvss_to_severity(3.99) == "low"
        assert cvss_to_severity(6.99) == "medium"
        assert cvss_to_severity(8.99) == "high"
