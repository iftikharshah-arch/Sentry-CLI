from types import SimpleNamespace

from app.services.report_generation.finding_quality import assess_finding, duplicate_key


def _finding(**overrides):
    values = {
        "module_name": "xss_scanner",
        "category": "reflected_xss",
        "title": "Reflected input",
        "severity": "high",
        "evidence": "marker reflected in HTML text context",
        "affected_url": "https://example.test/search?q=probe",
        "parameter_name": "q",
        "confidence": "medium",
        "verification_status": "likely",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_missing_evidence_cannot_be_presented_as_confirmed():
    result = assess_finding(
        _finding(evidence="N/A", confidence="confirmed", verification_status="confirmed")
    )
    assert result.evidence_status == "missing"
    assert result.verification_status == "requires_manual_verification"
    assert result.report_section == "potential_vulnerabilities"


def test_verified_finding_with_evidence_is_confirmed():
    result = assess_finding(_finding(confidence="high", verification_status="verified"))
    assert result.evidence_status == "captured"
    assert result.report_section == "confirmed_vulnerabilities"


def test_high_confidence_without_verification_is_not_confirmed():
    result = assess_finding(_finding(confidence="high", verification_status="likely"))
    assert result.report_section == "potential_vulnerabilities"
    assert result.verification_status == "likely"


def test_exact_duplicate_has_same_key_despite_whitespace_and_case():
    first = _finding(evidence="Header: value\nBody marker")
    second = _finding(evidence="  header: VALUE  body marker ")
    assert duplicate_key(first) == duplicate_key(second)


def test_different_affected_location_is_not_deduplicated():
    first = _finding(affected_url="https://example.test/a")
    second = _finding(affected_url="https://example.test/b")
    assert duplicate_key(first) != duplicate_key(second)


def test_different_parameter_is_not_deduplicated():
    first = _finding(parameter_name="q")
    second = _finding(parameter_name="page")
    assert duplicate_key(first) != duplicate_key(second)
