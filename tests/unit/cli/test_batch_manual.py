"""Real, executed test for app/cli/batch.py -- run directly."""

from __future__ import annotations

import tempfile
from datetime import datetime, timezone
from pathlib import Path

from app.cli.batch import (
    MAX_CIDR_HOSTS,
    BatchTargetsError,
    parse_targets_file,
    summarize_batch,
)
from app.cli.models import CLIScanResult
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus


def test_parse_targets_file_basic():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "targets.txt"
        path.write_text(
            "example.com\n"
            "\n"
            "# a comment\n"
            "  another.example.org  \n"
            "sub.example.net\n"
        )
        targets = parse_targets_file(path)
        print("basic targets:", targets)
        assert targets == ["example.com", "another.example.org", "sub.example.net"], targets


def test_parse_targets_file_cidr_slash_30():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "targets.txt"
        path.write_text("10.0.0.0/30\n")
        targets = parse_targets_file(path)
        print("/30 expansion:", targets)
        # Convention: ALL addresses in the network (network + broadcast
        # included), not just usable hosts -- documented in batch.py.
        assert targets == ["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"], targets
        assert len(targets) == 4


def test_parse_targets_file_cidr_too_large():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "targets.txt"
        # A /8 is ~16.7M addresses -- way over MAX_CIDR_HOSTS.
        path.write_text("10.0.0.0/8\n")
        try:
            parse_targets_file(path)
            raised = False
        except BatchTargetsError as exc:
            raised = True
            print("expected error raised:", exc)
        assert raised, "expected BatchTargetsError for oversized CIDR"


def test_parse_targets_file_cidr_invalid():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "targets.txt"
        path.write_text("999.999.999.0/24\n")
        try:
            parse_targets_file(path)
            raised = False
        except BatchTargetsError as exc:
            raised = True
            print("expected error raised for invalid CIDR:", exc)
        assert raised, "expected BatchTargetsError for invalid CIDR"


def test_parse_targets_file_mixed_domains_and_cidr_order_preserved():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "targets.txt"
        path.write_text("example.com\n10.0.0.0/30\nother.example.com\n")
        targets = parse_targets_file(path)
        print("mixed order:", targets)
        assert targets == [
            "example.com",
            "10.0.0.0",
            "10.0.0.1",
            "10.0.0.2",
            "10.0.0.3",
            "other.example.com",
        ], targets


def _make_result(target: str, severity: str | None) -> CLIScanResult:
    findings = []
    if severity is not None:
        findings.append(
            FindingCandidate(
                category="test_category",
                title=f"finding for {target}",
                description="synthetic",
                severity=severity,
            )
        )
    module_result = ModuleResult(
        module_name="dns_scanner",
        status=ModuleStatus.SUCCESS,
        summary="",
        findings=findings,
    )
    now = datetime(2026, 8, 18, 12, 0, 0, tzinfo=timezone.utc)
    return CLIScanResult(
        target_value=target,
        target_type="domain",
        resolved_ip="93.184.216.34",
        started_at=now,
        finished_at=now,
        module_results=[module_result],
    )


def test_summarize_batch_success_and_failure_mix():
    results = {
        "good1.example.com": _make_result("good1.example.com", "high"),
        "good2.example.com": _make_result("good2.example.com", None),
        "bad.example.com": ConnectionError("connection refused"),
    }
    summary = summarize_batch(results)
    print("summary:", summary)

    assert summary.total_targets == 3
    assert summary.completed_targets == 2
    assert summary.errored_targets == 1
    assert summary.total_findings == 1  # only good1 has a finding
    assert summary.per_target_highest_severity["good1.example.com"] == "high"
    assert summary.per_target_highest_severity["good2.example.com"] is None
    assert "bad.example.com" not in summary.per_target_highest_severity
    assert "bad.example.com" in summary.errored_target_details
    assert "connection refused" in summary.errored_target_details["bad.example.com"]
    assert summary.overall_highest_severity == "high"


def test_summarize_batch_all_errors():
    results = {
        "a.example.com": TimeoutError("timed out"),
        "b.example.com": OSError("dns failure"),
    }
    summary = summarize_batch(results)
    print("all-errors summary:", summary)
    assert summary.total_targets == 2
    assert summary.completed_targets == 0
    assert summary.errored_targets == 2
    assert summary.total_findings == 0
    assert summary.overall_highest_severity is None
    assert set(summary.errored_target_details.keys()) == {"a.example.com", "b.example.com"}


def main() -> None:
    tests = [
        test_parse_targets_file_basic,
        test_parse_targets_file_cidr_slash_30,
        test_parse_targets_file_cidr_too_large,
        test_parse_targets_file_cidr_invalid,
        test_parse_targets_file_mixed_domains_and_cidr_order_preserved,
        test_summarize_batch_success_and_failure_mix,
        test_summarize_batch_all_errors,
    ]
    for t in tests:
        print(f"--- running {t.__name__} ---")
        t()
        print(f"--- {t.__name__} PASSED ---")
    print(f"\nALL {len(tests)} TESTS PASSED. MAX_CIDR_HOSTS={MAX_CIDR_HOSTS}")


if __name__ == "__main__":
    main()
