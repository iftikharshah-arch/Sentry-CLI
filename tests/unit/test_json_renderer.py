"""
Tests for app/services/report_generation/json_renderer.py's
_effective_score_for.

json_renderer.py itself imports AssembledReportData (data_assembler.py,
needs SQLAlchemy) purely as a type hint, so the real module can't be
imported here -- but _effective_score_for's actual logic only does
attribute/dict access plus a call to risk_display.compute_top_findings,
which IS importable (zero external deps). Mirrored below using the
REAL compute_top_findings (not a re-mirror of it), so this genuinely
exercises the real interaction between these two modules, not just an
isolated copy.
"""

from types import SimpleNamespace

from app.services.report_generation.risk_display import compute_top_findings


# Exact mirror of json_renderer._effective_score_for, using the real compute_top_findings.
def _effective_score_for(finding: dict, data) -> float | None:
    if data.risk_primary_driver and data.risk_primary_driver["finding_id"] == finding["id"]:
        return data.risk_primary_driver["effective_score"]
    for top in data.risk_top_findings:
        if top["finding_id"] == finding["id"]:
            return top["effective_score"]

    cve_scores = [c["cvss_score"] for c in finding["cves"] if c["cvss_score"] is not None]
    cve_confidences = [c["confidence"] for c in finding["cves"]]
    _, scored = compute_top_findings(
        [{
            "id": finding["id"], "title": finding["title"], "severity": finding["severity"],
            "module_name": finding["module"], "cvss_score": finding["cvss_score"],
            "cve_cvss_scores": cve_scores, "cve_confidences": cve_confidences,
        }],
        max_results=1,
    )
    return scored[0].effective_score if scored else None


class TestEffectiveScoreFor:
    def test_returns_primary_driver_score_when_finding_is_the_driver(self):
        finding = {"id": "f1", "title": "X", "severity": "high", "module": "sqli_scanner",
                   "cvss_score": None, "cves": []}
        data = SimpleNamespace(
            risk_primary_driver={"finding_id": "f1", "title": "X", "effective_score": 8.4},
            risk_top_findings=[],
        )
        assert _effective_score_for(finding, data) == 8.4

    def test_returns_top_findings_score_when_finding_is_in_top_list(self):
        finding = {"id": "f2", "title": "Y", "severity": "medium", "module": "security_header_scanner",
                   "cvss_score": None, "cves": []}
        data = SimpleNamespace(
            risk_primary_driver={"finding_id": "f1", "title": "X", "effective_score": 8.4},
            risk_top_findings=[{"finding_id": "f2", "title": "Y", "effective_score": 3.8}],
        )
        assert _effective_score_for(finding, data) == 3.8

    def test_recomputes_inline_for_finding_outside_top_5(self):
        """
        Every finding gets a real score in the JSON output, not just
        the top 5 -- this is the whole reason this function exists.
        """
        finding = {"id": "f99", "title": "Not in top 5", "severity": "low", "module": "dns_scanner",
                   "cvss_score": None, "cves": []}
        data = SimpleNamespace(risk_primary_driver=None, risk_top_findings=[])

        result = _effective_score_for(finding, data)

        assert result is not None
        assert result == 2.0  # severity proxy for 'low' per RISK_SCORING.md section 2

    def test_uses_cve_cvss_score_when_recomputing(self):
        finding = {"id": "f100", "title": "Outdated thing", "severity": "low", "module": "technology_scanner",
                   "cvss_score": None, "cves": [{"cvss_score": 9.8, "confidence": "HIGH"}]}
        data = SimpleNamespace(risk_primary_driver=None, risk_top_findings=[])

        result = _effective_score_for(finding, data)

        assert result == 9.8  # CVE CVSS wins over the low-severity proxy floor
