from app.services.report_generation.score_provenance import score_provenance


def _finding(**overrides):
    value = {
        "id": "one",
        "title": "Possible issue",
        "category": "possible_issue",
        "severity": "high",
        "module_name": "directory_scanner",
        "cvss_score": None,
        "cve_cvss_scores": [],
        "cve_confidences": [],
        "confidence": "low",
        "verification_status": "possible",
        "finding_type": "potential_vulnerability",
    }
    value.update(overrides)
    return value


def test_severity_proxy_is_not_labeled_cvss():
    result = score_provenance(_finding())
    assert result.base_score == 7.0
    assert result.score_source == "severity_proxy_not_cvss"


def test_displayed_contribution_is_evidence_adjusted():
    result = score_provenance(_finding())
    assert result.evidence_factor == 0.3
    assert result.risk_contribution_score < result.base_score


def test_linked_cve_score_has_explicit_source():
    result = score_provenance(
        _finding(
            severity="medium",
            confidence="high",
            verification_status="confirmed",
            finding_type="vulnerability",
            cve_cvss_scores=[8.8],
            cve_confidences=["high"],
        )
    )
    assert result.base_score == 8.8
    assert result.score_source == "linked_cve_cvss"
