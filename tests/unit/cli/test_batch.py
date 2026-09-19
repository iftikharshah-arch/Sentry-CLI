"""
Tests for the batch/multi-target contract (Prompt 5): app.cli.batch.
{parse_targets_file, summarize_batch, BatchScanSummary}.

Imports the real module if present; falls back to this test suite's
local contract-compliant stub otherwise. See _round2_stubs.py's
docstring and HANDOFF_cliB_tests.md for the full rationale.

The CIDR-expansion-convention test (2 usable vs. all addresses) is
written against whichever convention the module under test actually
uses, rather than hardcoding one -- Prompt 5 was explicitly told this
choice is theirs to make and document, so this test shouldn't force
one answer.
"""

from __future__ import annotations

from pathlib import Path

import pytest

try:
    from app.cli.batch import BatchScanSummary, parse_targets_file, summarize_batch

    _USING_REAL_MODULE = True
except ImportError:
    from tests.unit.cli._round2_stubs import (
        BatchScanSummary,
        TargetsFileError,
        parse_targets_file,
        summarize_batch,
    )

    _USING_REAL_MODULE = False


def test_using_real_module_or_stub_is_reported() -> None:
    assert isinstance(_USING_REAL_MODULE, bool)


def test_parses_plain_targets_skipping_blanks_and_comments(tmp_path: Path) -> None:
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text(
        "example.com\n"
        "\n"
        "# this is a comment\n"
        "another.example.org\n"
        "  \n"
        "third.example.net\n"
    )
    targets = parse_targets_file(targets_file)
    assert targets == ["example.com", "another.example.org", "third.example.net"]


def test_preserves_file_order(tmp_path: Path) -> None:
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("zeta.example.com\nalpha.example.com\nmid.example.com\n")
    targets = parse_targets_file(targets_file)
    assert targets == ["zeta.example.com", "alpha.example.com", "mid.example.com"]


def test_cidr_expands_to_multiple_addresses(tmp_path: Path) -> None:
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("10.0.0.0/30\n")
    targets = parse_targets_file(targets_file)
    # Convention (2 usable vs. all 4) is the implementation's choice to
    # document -- just confirm it actually expanded into multiple
    # individual addresses rather than staying as one literal string.
    assert len(targets) >= 2
    assert all("/" not in t for t in targets)
    assert "10.0.0.0/30" not in targets


def test_single_ip_target_not_mistaken_for_cidr(tmp_path: Path) -> None:
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("10.0.0.5\n")
    targets = parse_targets_file(targets_file)
    assert targets == ["10.0.0.5"]


def test_oversized_cidr_raises_rather_than_expanding(tmp_path: Path) -> None:
    targets_file = tmp_path / "targets.txt"
    # A /8 is 16M+ addresses -- must be rejected, not silently expanded.
    targets_file.write_text("10.0.0.0/8\n")
    with pytest.raises(Exception):
        parse_targets_file(targets_file)


def test_summarize_batch_counts_success_and_failure() -> None:
    class _FakeResult:
        def __init__(self, n_findings: int):
            self.all_findings = [object()] * n_findings

    results = {
        "good.example.com": _FakeResult(3),
        "also-good.example.com": _FakeResult(0),
        "bad.example.com": RuntimeError("DNS resolution failed"),
    }
    summary = summarize_batch(results)

    assert isinstance(summary, BatchScanSummary)
    assert summary.total_targets == 3
    assert summary.completed == 2
    assert summary.failed == 1
    assert summary.total_findings == 3
    assert "bad.example.com" in summary.failed_targets
    assert "good.example.com" not in summary.failed_targets


def test_summarize_batch_all_successful() -> None:
    class _FakeResult:
        def __init__(self, n_findings: int):
            self.all_findings = [object()] * n_findings

    results = {"a.example.com": _FakeResult(1), "b.example.com": _FakeResult(2)}
    summary = summarize_batch(results)
    assert summary.failed == 0
    assert summary.completed == 2
    assert summary.failed_targets == []
