from app.services.risk_scoring.calculator import (
    RiskEngineService,
    compute_overall_risk_score,
    compute_top_findings,
    finding_evidence_factor,
)


_counter = 0


def _finding(
    module_name="port_scanner",
    severity="medium",
    category=None,
    cvss_score=None,
    cve_cvss_scores=None,
    cve_confidences=None,
    confidence=None,
    verification_status=None,
    finding_type=None,
    root_cause_key=None,
):
    global _counter
    _counter += 1
    return {
        "id": f"f{_counter}",
        "title": f"finding {_counter}",
        "category": category,
        "severity": severity,
        "module_name": module_name,
        "cvss_score": cvss_score,
        "cve_cvss_scores": cve_cvss_scores or [],
        "cve_confidences": cve_confidences or [],
        "confidence": confidence,
        "verification_status": verification_status,
        "finding_type": finding_type,
        "root_cause_key": root_cause_key,
    }


class TestEvidenceFactors:
    def test_confirmed_high_confidence_vulnerability_gets_full_weight(self):
        finding = _finding(confidence="HIGH", verification_status="CONFIRMED", finding_type="VULNERABILITY")
        assert finding_evidence_factor(finding) == 1.0

    def test_low_confidence_overrides_confirmed_label_conservatively(self):
        finding = _finding(confidence="LOW", verification_status="CONFIRMED")
        assert finding_evidence_factor(finding) == 0.3

    def test_informational_finding_contributes_zero(self):
        assert finding_evidence_factor(_finding(finding_type="INFORMATIONAL")) == 0.0

    def test_legacy_sqli_indicator_is_discounted(self):
        assert finding_evidence_factor(_finding(category="sqli_indicator", severity="high")) == 0.3


class TestComputeOverallRiskScore:
    def test_no_findings_returns_none(self):
        assert compute_overall_risk_score([]) is None

    def test_only_informational_findings_returns_zero(self):
        findings = [_finding(severity="info"), _finding(finding_type="informational", severity="high")]
        assert compute_overall_risk_score(findings) == 0.0

    def test_confirmed_critical_finding_retains_full_score(self):
        result = compute_overall_risk_score(
            [_finding(severity="critical", verification_status="confirmed", confidence="high")]
        )
        assert result == 9.0

    def test_possible_sqli_does_not_create_critical_score(self):
        result = compute_overall_risk_score(
            [_finding(module_name="sqli_scanner", category="sqli_indicator", severity="high")]
        )
        assert result == 2.5  # 7.0 * 1.2 * 0.3 = 2.52 -> 2.5

    def test_many_same_category_findings_do_not_add_volume(self):
        findings = [
            _finding(
                module_name="sensitive_file_scanner",
                category="exposed_sensitive_file",
                severity="high",
                verification_status="confirmed",
            )
            for _ in range(30)
        ]
        # Base is 7 * 1.15 = 8.05; every row has the same root cause.
        assert compute_overall_risk_score(findings) == 8.1

    def test_independent_confirmed_root_causes_can_add_volume(self):
        findings = [
            _finding(severity="critical", category="remote_code_execution", verification_status="confirmed"),
            _finding(severity="high", category="sql_injection", verification_status="confirmed"),
        ]
        assert compute_overall_risk_score(findings) == 9.5

    def test_low_confidence_finding_cannot_add_volume(self):
        findings = [
            _finding(severity="high", category="confirmed_a", verification_status="confirmed"),
            _finding(severity="critical", category="possible_b", confidence="low"),
        ]
        # Base remains confirmed_a=7.0; possible_b=2.7 and adds no volume.
        assert compute_overall_risk_score(findings) == 7.0

    def test_score_is_clamped_to_ten(self):
        findings = [
            _finding(module_name="sqli_scanner", severity="critical", verification_status="confirmed")
        ]
        assert compute_overall_risk_score(findings) == 10.0


class TestTopFindings:
    def test_zero_contribution_observations_are_not_risk_drivers(self):
        primary, top = compute_top_findings([_finding(severity="info")])
        assert primary is None
        assert top == []

    def test_verified_finding_ranks_above_unverified_high_severity_indicator(self):
        possible = _finding(
            module_name="sqli_scanner", category="sqli_indicator", severity="critical"
        )
        verified = _finding(category="tls_certificate_expired", severity="high", verification_status="confirmed")
        primary, top = compute_top_findings([possible, verified])
        assert primary.finding_id == verified["id"]
        assert top[0].evidence_factor == 1.0


class TestRiskEngineServiceInterface:
    def test_service_matches_module_function(self):
        findings = [_finding(severity="high")]
        assert RiskEngineService.compute_overall_risk_score(findings) == compute_overall_risk_score(findings)

    def test_band_for_score_accessible_via_service(self):
        assert RiskEngineService.band_for_score(9.5).name == "Critical"
