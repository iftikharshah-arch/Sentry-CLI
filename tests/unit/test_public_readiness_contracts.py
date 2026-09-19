"""Local-only release-contract checks; no target connections are made."""

from datetime import datetime, timezone

from app.cli.formatters.registry import FORMATTER_REGISTRY
from app.cli.models import CLIScanResult
from app.cli.result_processing import prepare_result
from app.engine.scanners.base import FindingCandidate, FindingLocation, ModuleResult, ModuleStatus


def _result() -> CLIScanResult:
    return CLIScanResult(
        target_value="example.test", target_type="domain", resolved_ip="203.0.113.10",
        started_at=datetime.now(timezone.utc), finished_at=datetime.now(timezone.utc),
        module_results=[
            ModuleResult(module_name="demo", status=ModuleStatus.SUCCESS, findings=[FindingCandidate(
                category="demo_observation", title="Demo finding", description="Safe test evidence",
                severity="low", lifecycle="observation", rule_id="VULNSCAN-DEMO-1",
                rule_version="1", location=FindingLocation(kind="url", value="https://example.test/"),
            )]),
            ModuleResult(module_name="timeout_demo", status=ModuleStatus.FAILURE,
                         summary="Module timed out before completing.", error_message="Module timed out after 1s.",
                         error_kind="timeout", retryable=True),
        ],
    )


def test_all_formatters_expose_or_preserve_partial_scan_context():
    result = prepare_result(_result())
    assert result.completion_status == "partial"
    assert result.risk_score_provenance["formula_version"] == "1"
    rendered = {name: formatter.render(result) for name, formatter in FORMATTER_REGISTRY.items()}
    assert '"completion_status": "partial"' in rendered["json"]
    assert "Completion status" in rendered["markdown"]
    assert "Scan Completion" in rendered["html"]
    assert "VULNSCAN-DEMO-1" in rendered["sarif"]
    assert "VULNSCAN-DEMO-1" in rendered["csv"]
    assert 'completion_status="partial"' in rendered["junit"]


def test_secret_values_are_removed_from_report_processing():
    result = _result()
    result.module_results[0].raw_data = {"set_cookie": "sessionid=super-secret"}
    rendered = FORMATTER_REGISTRY["json"].render(prepare_result(result))
    assert "super-secret" not in rendered


def test_legacy_finding_is_normalized_before_any_formatter_sees_it():
    result = _result()
    legacy = FindingCandidate(category="legacy check", title="Legacy", description="d", severity="low")
    result.module_results[0].findings = [legacy]
    prepared = prepare_result(result)
    finding = prepared.module_results[0].findings[0]
    assert finding.rule_id == "VULNSCAN-DEMO-LEGACY-CHECK"
    assert finding.rule_version == "1"
    assert finding.lifecycle == "likely"
    assert finding.location.kind == "host_port"
