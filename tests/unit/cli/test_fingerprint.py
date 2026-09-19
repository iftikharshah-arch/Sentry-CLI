"""
Tests for the FINGERPRINT CONTRACT (Prompt 1): app.cli.fingerprint.
fingerprint_for(module_name: str, finding: FindingCandidate) -> str

Imports the real module if present; falls back to this test suite's
local contract-compliant stub (tests/unit/cli/_round2_stubs.py)
otherwise, so these tests execute for real in either case. See that
stub module's docstring and HANDOFF_cliB_tests.md for the full
rationale.
"""

from __future__ import annotations

import sys

# Matches the convention already used by this directory's
# test_*_manual.py scripts (see e.g. test_throttle_manual.py): lets
# `python3 tests/unit/cli/test_fingerprint.py` resolve the `app`/
# `tests` packages when run directly with CWD=backend/, without
# requiring PYTHONPATH to be set or the file to be invoked as
# `python3 -m tests.unit.cli.test_fingerprint`. Harmless/unused under
# real pytest, which resolves these packages its own way via
# tests/pytest.ini + rootdir.
sys.path.insert(0, ".")

try:
    from app.cli.fingerprint import fingerprint_for

    _USING_REAL_MODULE = True
except ImportError:
    from tests.unit.cli._round2_stubs import fingerprint_for

    _USING_REAL_MODULE = False

from app.engine.scanners.base import FindingCandidate


def _finding(**overrides) -> FindingCandidate:
    defaults = dict(
        category="sql-injection",
        title="Boolean-based blind SQL injection",
        description="The id parameter is vulnerable.",
        severity="critical",
        affected_url="https://example.com/product?id=1",
        parameter_name="id",
    )
    defaults.update(overrides)
    return FindingCandidate(**defaults)


def test_using_real_module_or_stub_is_reported() -> None:
    # Not a real assertion about behavior -- just makes it visible in
    # test output/collection which code path is under test, since the
    # gatekeeper needs to be able to tell at a glance whether Prompt 1
    # has landed yet.
    assert isinstance(_USING_REAL_MODULE, bool)


def test_fingerprint_is_a_nonempty_string() -> None:
    fp = fingerprint_for("sqli_scanner", _finding())
    assert isinstance(fp, str)
    assert len(fp) > 0


def test_fingerprint_is_deterministic() -> None:
    finding = _finding()
    fp1 = fingerprint_for("sqli_scanner", finding)
    fp2 = fingerprint_for("sqli_scanner", finding)
    assert fp1 == fp2


def test_fingerprint_stable_across_separately_constructed_equal_findings() -> None:
    fp1 = fingerprint_for("sqli_scanner", _finding())
    fp2 = fingerprint_for("sqli_scanner", _finding())
    assert fp1 == fp2


def test_fingerprint_unaffected_by_severity_change() -> None:
    """A re-scan finding the same underlying issue at a different
    reported severity (e.g. confidence tuning between scans) must
    still be treated as the SAME finding -- this is exactly the
    property compare_core's fingerprint-aware matching (Prompt 1's
    proposed diff) depends on."""
    fp_critical = fingerprint_for("sqli_scanner", _finding(severity="critical"))
    fp_high = fingerprint_for("sqli_scanner", _finding(severity="high"))
    assert fp_critical == fp_high


def test_fingerprint_unaffected_by_description_change() -> None:
    fp1 = fingerprint_for("sqli_scanner", _finding(description="Original wording."))
    fp2 = fingerprint_for("sqli_scanner", _finding(description="Reworded on a later scan."))
    assert fp1 == fp2


def test_fingerprint_changes_with_different_category() -> None:
    fp1 = fingerprint_for("sqli_scanner", _finding(category="sql-injection"))
    fp2 = fingerprint_for("sqli_scanner", _finding(category="nosql-injection"))
    assert fp1 != fp2


def test_fingerprint_changes_with_different_title() -> None:
    fp1 = fingerprint_for("sqli_scanner", _finding(title="Boolean-based blind SQL injection"))
    fp2 = fingerprint_for("sqli_scanner", _finding(title="Time-based blind SQL injection"))
    assert fp1 != fp2


def test_fingerprint_changes_with_different_affected_url() -> None:
    fp1 = fingerprint_for("sqli_scanner", _finding(affected_url="https://example.com/a?id=1"))
    fp2 = fingerprint_for("sqli_scanner", _finding(affected_url="https://example.com/b?id=1"))
    assert fp1 != fp2


def test_fingerprint_changes_with_different_parameter_name() -> None:
    fp1 = fingerprint_for("sqli_scanner", _finding(parameter_name="id"))
    fp2 = fingerprint_for("sqli_scanner", _finding(parameter_name="user_id"))
    assert fp1 != fp2


def test_fingerprint_changes_with_different_module() -> None:
    finding = _finding()
    fp1 = fingerprint_for("sqli_scanner", finding)
    fp2 = fingerprint_for("nosqli_scanner", finding)
    assert fp1 != fp2


def test_fingerprint_handles_none_affected_url_and_parameter() -> None:
    # Many findings legitimately have no URL/parameter (e.g. DNS
    # findings) -- must not crash.
    fp = fingerprint_for("dns_scanner", _finding(affected_url=None, parameter_name=None))
    assert isinstance(fp, str) and len(fp) > 0


if __name__ == "__main__":
    # This file is written as real pytest (plain `assert`, `def test_*`
    # functions -- see module docstring) so it collects and runs under
    # `pytest tests/unit/cli/ -v` once pytest is available. It was NOT
    # runnable as a single reproducible command before this block
    # existed: pytest isn't installed in this sandbox, so "ran the
    # tests" previously meant importing and calling each function by
    # hand, which isn't something a reviewer could rerun to check the
    # claim. This block closes that gap with a minimal stdlib-only
    # runner -- no pytest dependency, no change to the test functions
    # above, no assert-rewriting magic -- so `python3 test_fingerprint.py`
    # is a real, rerunnable way to execute every test_* function in
    # this module and see PASS/FAIL per test, matching the convention
    # already used by this directory's test_*_manual.py scripts
    # (test_auth_manual.py, test_batch_manual.py, test_throttle_manual.py).
    import sys
    import traceback

    test_functions = [
        (name, obj)
        for name, obj in sorted(globals().items())
        if name.startswith("test_") and callable(obj)
    ]

    passed = 0
    failed = 0
    for name, fn in test_functions:
        try:
            fn()
        except AssertionError as exc:
            failed += 1
            print(f"FAIL: {name}: {exc}")
        except Exception:
            failed += 1
            print(f"FAIL: {name}: unexpected exception")
            traceback.print_exc()
        else:
            passed += 1
            print(f"PASS: {name}")

    print()
    print(f"=== RESULTS: {passed} passed, {failed} failed "
          f"(using {'real app.cli.fingerprint' if _USING_REAL_MODULE else 'local stub'}) ===")
    sys.exit(1 if failed else 0)
