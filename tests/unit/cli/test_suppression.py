"""
Tests for the suppression/baseline contract (Prompt 2):
app.cli.suppression.{load_suppressions, apply_suppressions,
SuppressionEntry, SuppressionOutcome}.

Imports the real module if present; falls back to this test suite's
local contract-compliant stub otherwise. See _round2_stubs.py's
docstring and HANDOFF_cliB_tests.md for the full rationale, including
the exception-type caveat: the malformed-config test below can only
assert "some exception was raised" against a real Prompt 2 module
whose exception class name is unknown to this sandbox -- it asserts
against the stub's own SuppressionError when running against the stub,
and a broad Exception when it isn't (see test body).
"""

from __future__ import annotations

from datetime import date, timedelta

import pytest

try:
    from app.cli.suppression import (
        SuppressionEntry,
        apply_suppressions,
        load_suppressions,
    )

    _USING_REAL_MODULE = True
    _EXPECTED_ERROR_TYPE = Exception  # unknown real exception class -- broad
except ImportError:
    from tests.unit.cli._round2_stubs import (
        SuppressionEntry,
        SuppressionError,
        apply_suppressions,
        load_suppressions,
    )

    _USING_REAL_MODULE = False
    _EXPECTED_ERROR_TYPE = SuppressionError

from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus
from app.cli.models import CLIScanResult
from datetime import datetime, timezone


def _finding(**overrides) -> FindingCandidate:
    defaults = dict(
        category="sql-injection",
        title="Boolean-based blind SQL injection",
        description="desc",
        severity="critical",
        affected_url="https://example.com/product?id=1",
        parameter_name="id",
    )
    defaults.update(overrides)
    return FindingCandidate(**defaults)


def _fingerprint_of(module_name: str, finding: FindingCandidate) -> str:
    try:
        from app.cli.fingerprint import fingerprint_for
    except ImportError:
        from tests.unit.cli._round2_stubs import fingerprint_for
    return fingerprint_for(module_name, finding)


@pytest.fixture
def scan_result_with_one_finding() -> CLIScanResult:
    finding = _finding()
    module_result = ModuleResult(
        module_name="sqli_scanner",
        status=ModuleStatus.SUCCESS,
        summary="1 finding",
        findings=[finding],
    )
    return CLIScanResult(
        target_value="example.com",
        target_type="domain",
        resolved_ip="93.184.216.34",
        started_at=datetime(2026, 8, 19, 12, 0, 0, tzinfo=timezone.utc),
        finished_at=datetime(2026, 8, 19, 12, 1, 0, tzinfo=timezone.utc),
        module_results=[module_result],
    )


def test_missing_suppression_file_returns_empty_list(tmp_path) -> None:
    missing = tmp_path / "does-not-exist.toml"
    assert load_suppressions(missing) == []


def test_malformed_toml_raises_a_clear_error(tmp_path) -> None:
    bad = tmp_path / "suppressions.toml"
    bad.write_text("this is not [ valid toml")
    with pytest.raises(_EXPECTED_ERROR_TYPE):
        load_suppressions(bad)


def test_active_suppression_filters_matching_finding(
    tmp_path, scan_result_with_one_finding: CLIScanResult
) -> None:
    finding = scan_result_with_one_finding.module_results[0].findings[0]
    fp = _fingerprint_of("sqli_scanner", finding)

    entries = [SuppressionEntry(fingerprint=fp, reason="Accepted risk -- TICKET-1")]
    outcome = apply_suppressions(scan_result_with_one_finding, entries)

    remaining = [f for mr in outcome.result.module_results for f in mr.findings]
    assert remaining == []
    assert outcome.suppressed_count == 1


def test_expired_suppression_does_not_filter_finding(
    scan_result_with_one_finding: CLIScanResult,
) -> None:
    finding = scan_result_with_one_finding.module_results[0].findings[0]
    fp = _fingerprint_of("sqli_scanner", finding)
    yesterday = (date.today() - timedelta(days=1)).isoformat()

    entries = [
        SuppressionEntry(fingerprint=fp, reason="expired entry", expires=yesterday)
    ]
    outcome = apply_suppressions(scan_result_with_one_finding, entries)

    remaining = [f for mr in outcome.result.module_results for f in mr.findings]
    # Fails open: expired suppressions must NOT hide the finding.
    assert len(remaining) == 1
    assert outcome.suppressed_count == 0


def test_non_matching_fingerprint_does_not_filter_anything(
    scan_result_with_one_finding: CLIScanResult,
) -> None:
    entries = [SuppressionEntry(fingerprint="does-not-match-anything", reason="n/a")]
    outcome = apply_suppressions(scan_result_with_one_finding, entries)
    remaining = [f for mr in outcome.result.module_results for f in mr.findings]
    assert len(remaining) == 1
    assert outcome.suppressed_count == 0


def test_apply_suppressions_with_empty_list_is_a_no_op(
    scan_result_with_one_finding: CLIScanResult,
) -> None:
    outcome = apply_suppressions(scan_result_with_one_finding, [])
    remaining = [f for mr in outcome.result.module_results for f in mr.findings]
    assert len(remaining) == 1
    assert outcome.suppressed_count == 0
