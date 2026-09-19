"""
Tests for app/services/report_generation/recommendations.py.

Zero dependencies, genuinely executed live during development -- see
the corresponding transcript. Category strings here are verified
against the real scanner source (grep "category=" across
app/scanners/*.py), not assumed from REPORT_SPECIFICATION.md's
example table, which uses a different name for one category
("sensitive_file_exposed" vs the real "exposed_sensitive_file").
"""

from app.services.report_generation.recommendations import render, render_for_finding

_FALLBACK = "Review this finding manually; no automated recommendation is available for this category."


class TestRecommendationTemplates:
    def test_known_category_renders_with_all_placeholders(self):
        result = render(
            "missing_security_header",
            {"header_name": "Content-Security-Policy", "risk_description": "clickjacking and injection attacks"},
        )
        assert "Content-Security-Policy" in result
        assert "clickjacking and injection attacks" in result

    def test_outdated_technology_template(self):
        result = render(
            "outdated_technology",
            {"technology_name": "nginx", "detected_version": "1.18.0", "cve_id": "CVE-2023-44487"},
        )
        assert "nginx" in result
        assert "CVE-2023-44487" in result

    def test_unknown_category_falls_back(self):
        assert render("some_totally_unknown_category", {}) == _FALLBACK

    def test_missing_placeholder_falls_back_instead_of_crashing_or_leaking_literal(self):
        result = render("missing_security_header", {"header_name": "X-Frame-Options"})
        assert result == _FALLBACK
        assert "{risk_description}" not in result

    def test_exposed_sensitive_file_real_scanner_category_name(self):
        result = render("exposed_sensitive_file", {"path": ".env"})
        assert ".env" in result

    def test_all_real_scanner_categories_have_templates(self):
        """
        Every category string a scanner actually emits (verified via
        grep against app/scanners/*.py) must render something other
        than the generic fallback -- catches silent template/category
        name drift before it ships.
        """
        real_categories_and_context = {
            "risky_http_methods_enabled": {"methods": "TRACE, PUT"},
            "missing_security_header": {"header_name": "HSTS", "risk_description": "downgrade attacks"},
            "exposed_sensitive_file": {"path": ".git/config"},
            "sqli_indicator": {"parameter": "id", "endpoint": "/search"},
            "tls_certificate_invalid": {},
            "weak_tls_protocol": {"protocol": "TLSv1.0"},
            "tls_certificate_expired": {},
            "xss_indicator": {"parameter": "q", "endpoint": "/search"},
            "outdated_technology": {"technology_name": "nginx", "detected_version": "1.18", "cve_id": "CVE-X"},
        }
        for category, context in real_categories_and_context.items():
            result = render(category, context)
            assert result != _FALLBACK, f"category '{category}' unexpectedly fell back to generic text"

    def test_render_for_finding_wraps_correctly(self):
        rec = render_for_finding("finding-uuid-123", "sqli_indicator", {"parameter": "id", "endpoint": "/search"})
        assert rec.finding_id == "finding-uuid-123"
        assert "id" in rec.text and "/search" in rec.text
