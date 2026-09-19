"""
Pytest conversion of the round-1 test_cli_history_and_compare_manual.py
script. Same real-filesystem exercises (tmp_path instead of a manually
managed tempfile.TemporaryDirectory), same assertions, same error-path
coverage -- as real pytest test functions. See HANDOFF_cliB_tests.md
for what could/couldn't be executed here.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.cli.commands import compare_core, history_core


def _make_report(target, findings_by_module, highest_severity="high", when=None):
    when = when or datetime.now(timezone.utc)
    return {
        "schema_version": 1,
        "target_value": target,
        "target_type": "domain",
        "resolved_ip": "203.0.113.10",
        "started_at": when.isoformat(),
        "finished_at": when.isoformat(),
        "highest_severity": highest_severity,
        "modules": [
            {
                "module_name": module_name,
                "status": "success",
                "summary": "",
                "error_message": None,
                "findings": findings,
            }
            for module_name, findings in findings_by_module.items()
        ],
    }


def _finding(category, title, severity="medium", affected_url="https://example.com/"):
    return {
        "category": category,
        "title": title,
        "description": "desc",
        "severity": severity,
        "evidence": None,
        "cvss_score": None,
        "confidence": None,
        "verification_status": None,
        "finding_type": None,
        "manual_verification_required": None,
        "detection_method": None,
        "affected_url": affected_url,
        "parameter_name": None,
        "request_evidence": None,
        "response_evidence": None,
        "root_cause_key": None,
    }


# ---------------------------------------------------------------------------
# history_core


def test_missing_history_dir_returns_empty_list(tmp_path: Path) -> None:
    history_dir = tmp_path / "history"
    assert history_core.list_scans(history_dir) == []


@pytest.fixture
def populated_history_dir(tmp_path: Path) -> Path:
    history_dir = tmp_path / "history"
    history_dir.mkdir(parents=True)

    t1 = datetime(2026, 8, 1, 12, 0, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 8, 15, 9, 30, 0, tzinfo=timezone.utc)
    t3 = datetime(2026, 8, 16, 23, 59, 59, tzinfo=timezone.utc)

    r1 = _make_report("example.com", {"port_scanner": [_finding("open_port", "Port 22 open")]}, "low", t1)
    r2 = _make_report("example.com", {"port_scanner": [_finding("open_port", "Port 22 open")]}, "high", t2)
    r3 = _make_report(
        "other-target.org", {"tls_scanner": [_finding("weak_cipher", "Weak cipher")]}, "critical", t3
    )

    for target, report, when in [
        ("example.com", r1, t1),
        ("example.com", r2, t2),
        ("other-target.org", r3, t3),
    ]:
        fname = history_core.build_history_filename(target, when)
        (history_dir / fname).write_text(json.dumps(report))

    # Malformed file present too, to prove it's skipped, not fatal.
    (history_dir / "20260817T000000Z_broken.json").write_text("{not valid json")

    return history_dir


def test_list_scans_skips_malformed_file(populated_history_dir: Path) -> None:
    entries = history_core.list_scans(populated_history_dir)
    assert len(entries) == 3


def test_list_scans_is_newest_first(populated_history_dir: Path) -> None:
    entries = history_core.list_scans(populated_history_dir)
    assert [e["target"] for e in entries] == ["other-target.org", "example.com", "example.com"]


def test_list_scans_surfaces_highest_severity(populated_history_dir: Path) -> None:
    entries = history_core.list_scans(populated_history_dir)
    assert entries[0]["highest_severity"] == "critical"
    assert entries[1]["highest_severity"] == "high"


def test_show_by_index_newest(populated_history_dir: Path) -> None:
    shown = history_core.show_scan("0", populated_history_dir)
    assert shown["target_value"] == "other-target.org"


def test_show_by_index_oldest(populated_history_dir: Path) -> None:
    shown = history_core.show_scan("2", populated_history_dir)
    assert shown["highest_severity"] == "low"


def test_show_by_exact_filename(populated_history_dir: Path) -> None:
    t2 = datetime(2026, 8, 15, 9, 30, 0, tzinfo=timezone.utc)
    fname = history_core.build_history_filename("example.com", t2)
    shown = history_core.show_scan(fname, populated_history_dir)
    assert shown["highest_severity"] == "high"


def test_show_by_filename_without_json_suffix(populated_history_dir: Path) -> None:
    t2 = datetime(2026, 8, 15, 9, 30, 0, tzinfo=timezone.utc)
    fname = history_core.build_history_filename("example.com", t2)
    shown = history_core.show_scan(fname[:-5], populated_history_dir)
    assert shown["highest_severity"] == "high"


def test_show_out_of_range_index_raises(populated_history_dir: Path) -> None:
    with pytest.raises(history_core.HistoryEntryError):
        history_core.show_scan("999", populated_history_dir)


def test_show_missing_filename_raises(populated_history_dir: Path) -> None:
    with pytest.raises(history_core.HistoryEntryError):
        history_core.show_scan("does-not-exist", populated_history_dir)


def test_show_malformed_json_raises(populated_history_dir: Path) -> None:
    with pytest.raises(history_core.HistoryEntryError):
        history_core.show_scan("20260817T000000Z_broken", populated_history_dir)


def test_show_path_traversal_rejected(populated_history_dir: Path) -> None:
    with pytest.raises(history_core.HistoryEntryError):
        history_core.show_scan("../../../etc/passwd", populated_history_dir)


# ---------------------------------------------------------------------------
# compare_core


@pytest.fixture
def before_after_reports():
    before = _make_report(
        "example.com",
        {
            "port_scanner": [
                _finding("open_port", "Port 22 open", "low", "example.com:22"),
                _finding("open_port", "Port 80 open", "info", "example.com:80"),
            ],
            "tls_scanner": [
                _finding("weak_cipher", "Weak cipher suite", "medium", "example.com:443"),
            ],
        },
    )
    after = _make_report(
        "example.com",
        {
            "port_scanner": [
                _finding("open_port", "Port 22 open", "low", "example.com:22"),  # unchanged
                # Port 80 finding gone -> resolved
                _finding("open_port", "Port 8080 open", "medium", "example.com:8080"),  # new
            ],
            "tls_scanner": [
                _finding("weak_cipher", "Weak cipher suite", "medium", "example.com:443"),  # unchanged
            ],
        },
    )
    return before, after


def test_compare_detects_new_finding(before_after_reports) -> None:
    before, after = before_after_reports
    result = compare_core.compare_reports(before, after)
    assert len(result["new"]) == 1
    assert result["new"][0]["title"] == "Port 8080 open"


def test_compare_detects_resolved_finding(before_after_reports) -> None:
    before, after = before_after_reports
    result = compare_core.compare_reports(before, after)
    assert len(result["resolved"]) == 1
    assert result["resolved"][0]["title"] == "Port 80 open"


def test_compare_detects_unchanged_findings(before_after_reports) -> None:
    before, after = before_after_reports
    result = compare_core.compare_reports(before, after)
    assert len(result["unchanged"]) == 2


def test_compare_identical_reports_has_no_new_or_resolved(before_after_reports) -> None:
    before, _after = before_after_reports
    result = compare_core.compare_reports(before, before)
    assert len(result["new"]) == 0
    assert len(result["resolved"]) == 0
    assert len(result["unchanged"]) == 3


def test_compare_via_load_report_round_trip(tmp_path: Path, before_after_reports) -> None:
    before, after = before_after_reports
    p1 = tmp_path / "before.json"
    p2 = tmp_path / "after.json"
    p1.write_text(json.dumps(before))
    p2.write_text(json.dumps(after))

    loaded_before = compare_core.load_report(p1)
    loaded_after = compare_core.load_report(p2)
    result_from_files = compare_core.compare_reports(loaded_before, loaded_after)
    result_in_memory = compare_core.compare_reports(before, after)
    assert result_from_files == result_in_memory


def test_load_report_raises_on_bad_json(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(compare_core.CompareReportError):
        compare_core.load_report(bad)


def test_load_report_raises_on_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(compare_core.CompareReportError):
        compare_core.load_report(missing)


def test_load_report_rejects_json_without_modules_key(tmp_path: Path) -> None:
    not_a_report = tmp_path / "not_a_report.json"
    not_a_report.write_text(json.dumps({"foo": "bar"}))
    with pytest.raises(compare_core.CompareReportError):
        compare_core.load_report(not_a_report)
