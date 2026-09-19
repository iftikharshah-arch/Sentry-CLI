"""
Shared fixtures for tests/unit/cli/.

Kept deliberately small and stdlib/dataclass-only -- these fixtures
build real CLIScanResult/ModuleResult/FindingCandidate objects, no
mocking framework needed, so every test file can import and use them
without any extra dependency beyond pytest itself.

Individual test files that need bespoke, test-specific data (most of
the round-1 formatter conversions do -- their assertions are tied to
very particular finding titles/severities) keep their own local
builder functions rather than forcing everything through one
one-size-fits-all fixture. What's shared here is the common, reusable
shape: a single finding, a single module result, and a minimal
end-to-end CLIScanResult -- useful for round-2 tests (fingerprint,
suppression, throttle, batch) that don't care about specific finding
content, just need "a valid one" to exercise their own logic against.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.cli.models import CLIScanResult
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus


def make_finding(
    *,
    category: str = "test_category",
    title: str = "Test finding",
    description: str = "A synthetic finding for tests.",
    severity: str = "medium",
    affected_url: str | None = "https://example.com/",
    parameter_name: str | None = None,
    evidence: str | None = None,
    confidence: str | None = None,
) -> FindingCandidate:
    """Factory, not a fixture itself, so tests can call it repeatedly
    with different overrides in a loop -- exposed as both a bare
    function (import it directly) and via the `make_finding` fixture
    below for tests that prefer fixture-style access."""
    return FindingCandidate(
        category=category,
        title=title,
        description=description,
        severity=severity,
        affected_url=affected_url,
        parameter_name=parameter_name,
        evidence=evidence,
        confidence=confidence,
    )


def make_module_result(
    *,
    module_name: str = "test_scanner",
    status: ModuleStatus = ModuleStatus.SUCCESS,
    findings: list[FindingCandidate] | None = None,
    summary: str = "",
    error_message: str | None = None,
) -> ModuleResult:
    return ModuleResult(
        module_name=module_name,
        status=status,
        summary=summary,
        findings=findings if findings is not None else [],
        error_message=error_message,
    )


def make_scan_result(
    *,
    target_value: str = "example.com",
    target_type: str = "domain",
    resolved_ip: str | None = "93.184.216.34",
    module_results: list[ModuleResult] | None = None,
    started_at: datetime | None = None,
    duration_seconds: float = 60.0,
) -> CLIScanResult:
    started = started_at or datetime(2026, 8, 19, 12, 0, 0, tzinfo=timezone.utc)
    finished = started + timedelta(seconds=duration_seconds)
    return CLIScanResult(
        target_value=target_value,
        target_type=target_type,
        resolved_ip=resolved_ip,
        started_at=started,
        finished_at=finished,
        module_results=module_results if module_results is not None else [],
    )


@pytest.fixture
def finding_factory():
    """Returns the make_finding callable, so tests can do
    `finding_factory(severity="critical")` etc. without importing it
    directly if they prefer fixture-injection style."""
    return make_finding


@pytest.fixture
def module_result_factory():
    return make_module_result


@pytest.fixture
def scan_result_factory():
    return make_scan_result


@pytest.fixture
def minimal_scan_result() -> CLIScanResult:
    """A single module, single finding, ready-to-use CLIScanResult --
    for tests that just need *a* valid result and don't care about its
    specific content (fingerprint stability tests, suppression
    filtering tests, batch-summary tests, etc.)."""
    finding = make_finding(
        category="test_category",
        title="Example finding",
        severity="high",
        affected_url="https://example.com/vuln",
        parameter_name="id",
    )
    module_result = make_module_result(module_name="dns_scanner", findings=[finding])
    return make_scan_result(module_results=[module_result])


@pytest.fixture
def empty_scan_result() -> CLIScanResult:
    """Zero modules, zero findings -- the "clean scan" edge case every
    formatter/consumer needs to handle without crashing."""
    return make_scan_result(module_results=[])
