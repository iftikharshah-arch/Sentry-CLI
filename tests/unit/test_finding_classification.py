from dataclasses import field, make_dataclass

from app.services.finding_classification import classify_candidate


Candidate = make_dataclass(
    "Candidate",
    [
        ("category", str), ("severity", str), ("confidence", str | None, field(default=None)),
        ("verification_status", str | None, field(default=None)),
        ("finding_type", str | None, field(default=None)),
        ("manual_verification_required", bool | None, field(default=None)),
        ("root_cause_key", str | None, field(default=None)),
    ],
)


def test_sqli_indicator_is_possible_low_confidence():
    result = classify_candidate(Candidate("sqli_indicator", "medium"), "sqli_scanner")
    assert result.confidence == "low"
    assert result.verification_status == "possible"
    assert result.manual_verification_required is True


def test_api_documentation_is_an_observation():
    result = classify_candidate(Candidate("exposed_api_documentation", "info"), "api_security_scanner")
    assert result.finding_type == "observation"
    assert result.manual_verification_required is False


def test_content_validated_sensitive_file_is_confirmed():
    result = classify_candidate(Candidate("exposed_sensitive_file", "high"), "sensitive_file_scanner")
    assert result.confidence == "high"
    assert result.verification_status == "confirmed"


def test_explicit_scanner_values_override_policy():
    candidate = Candidate(
        "custom", "high", confidence="high", verification_status="confirmed",
        finding_type="vulnerability", manual_verification_required=False,
        root_cause_key="custom:one",
    )
    result = classify_candidate(candidate, "custom_scanner")
    assert result.confidence == "high"
    assert result.verification_status == "confirmed"
    assert result.root_cause_key == "custom:one"


def test_root_cause_defaults_to_module_and_category():
    result = classify_candidate(Candidate("weak_policy", "low"), "policy_scanner")
    assert result.root_cause_key == "policy_scanner:weak_policy"
