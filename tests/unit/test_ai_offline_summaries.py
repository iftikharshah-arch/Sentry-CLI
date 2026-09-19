from app.services.ai_intelligence.providers.offline_provider import (
    _build_executive_summary,
    _build_risk_summary,
)


def test_executive_summary_is_detailed_and_paragraph_broken():
    text = _build_executive_summary(
        {
            "target": "example.com",
            "total_findings": 4,
            "counts_by_severity": {"critical": 1, "high": 2, "medium": 1},
            "risk_overall_score": 9.5,
            "risk_band": "Critical",
            "risk_primary_driver": {"title": "Outdated service", "effective_score": 9.5},
        }
    )

    assert text.count("\n\n") == 2
    assert "accountable owners" in text
    assert "verification scan" in text


def test_risk_summary_explains_evidence_and_next_steps():
    text = _build_risk_summary(
        {
            "risk_overall_score": 8.0,
            "risk_band": "High",
            "risk_primary_driver": {"title": "Weak TLS", "effective_score": 8.0},
            "top_findings": [
                {"title": "Weak TLS"},
                {"title": "Exposed service"},
            ],
        }
    )

    assert "does not by itself prove" in text
    assert "targeted verification scan" in text
    assert text.count("\n\n") >= 2
