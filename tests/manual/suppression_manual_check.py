"""
Manual smoke-check script for app.cli.suppression -- run directly with
`python3 tests/manual/suppression_manual_check.py`. Written during an
earlier phase of this project when typer/rich/httpx/pydantic weren't
installable in the working sandbox; kept as a zero-dependency fallback
for anyone in the same situation (only needs this repo's own stdlib-only
app.cli/app.engine code, nothing else).

Gatekeeper Tier-1 fix (see HANDOFF_gatekeeper_tier1_verification.md,
Finding #7): this file used to live at tests/unit/cli/test_suppression_
manual.py, where pytest auto-collected it. Its `sys.exit(1 if FAIL else
0)` at module level crashed pytest's entire collection process with an
INTERNALERROR the moment `pytest tests/unit/` was run for real -- not
just failing this file, blocking every other test in the run too.
`tests/unit/cli/test_suppression.py` already covers the same ground as
real pytest tests (confirmed identical coverage before this move), so
this script is no longer needed for normal test runs -- moved out of
pytest's collection path entirely rather than converted to real
assertions, to preserve it as a standalone diagnostic for any future
Tier-2-constrained environment that can't install pytest either.
"""

import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, ".")

from app.cli.fingerprint import fingerprint_for
from app.cli.models import CLIScanResult
from app.cli.suppression import (
    SuppressionEntry,
    SuppressionError,
    apply_suppressions,
    load_suppressions,
)
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus

PASS = 0
FAIL = 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"PASS: {name}")
    else:
        FAIL += 1
        print(f"FAIL: {name} {detail}")


def make_finding(title: str, severity: str = "high", category: str = "xss") -> FindingCandidate:
    return FindingCandidate(
        category=category,
        title=title,
        description=f"desc for {title}",
        severity=severity,
        affected_url="https://example.com/page",
        parameter_name="q",
    )


def make_result(findings_by_module: dict[str, list[FindingCandidate]]) -> CLIScanResult:
    module_results = [
        ModuleResult(module_name=name, status=ModuleStatus.SUCCESS, findings=findings)
        for name, findings in findings_by_module.items()
    ]
    now = datetime.now(timezone.utc)
    return CLIScanResult(
        target_value="example.com",
        target_type="domain",
        resolved_ip="93.184.216.34",
        started_at=now,
        finished_at=now,
        module_results=module_results,
    )


print("=== load_suppressions: missing file -> [] ===")
missing_path = Path(tempfile.mkdtemp()) / "does-not-exist.toml"
entries = load_suppressions(missing_path)
check("missing file returns empty list", entries == [], f"got {entries!r}")

print()
print("=== load_suppressions: malformed TOML -> SuppressionError ===")
with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
    f.write("this is not [ valid toml")
    bad_path = Path(f.name)
try:
    load_suppressions(bad_path)
    check("malformed TOML raises SuppressionError", False, "no exception raised")
except SuppressionError as exc:
    check("malformed TOML raises SuppressionError", True)
    print(f"  message: {exc}")

print()
print("=== load_suppressions: missing required field -> SuppressionError ===")
with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
    f.write('[[suppressions]]\nreason = "no fingerprint here"\n')
    missing_field_path = Path(f.name)
try:
    load_suppressions(missing_field_path)
    check("entry missing 'fingerprint' raises SuppressionError", False, "no exception raised")
except SuppressionError as exc:
    check("entry missing 'fingerprint' raises SuppressionError", True)
    print(f"  message: {exc}")

print()
print("=== apply_suppressions: active, expired, and unmatched entries ===")

finding_a = make_finding("Reflected XSS in search", severity="high")
finding_b = make_finding("SQL injection in login", severity="critical", category="sqli")
finding_c = make_finding("Missing security header", severity="low", category="header")

result = make_result(
    {
        "xss_scanner": [finding_a],
        "sqli_scanner": [finding_b],
        "header_scanner": [finding_c],
    }
)

fp_a = fingerprint_for("xss_scanner", finding_a)
fp_b = fingerprint_for("sqli_scanner", finding_b)
fp_nonexistent = "0000000000000000"

today = datetime.now(timezone.utc).date()
yesterday_str = (today - timedelta(days=1)).isoformat()
next_year_str = (today.replace(year=today.year + 1)).isoformat()

suppressions = [
    SuppressionEntry(fingerprint=fp_a, reason="Accepted risk -- JIRA-1234", expires=next_year_str),
    SuppressionEntry(fingerprint=fp_b, reason="Was fixed, entry now stale", expires=yesterday_str),
    SuppressionEntry(fingerprint=fp_nonexistent, reason="Doesn't match anything in this scan"),
]

print(f"  fingerprint(finding_a) = {fp_a}")
print(f"  fingerprint(finding_b) = {fp_b}")

outcome = apply_suppressions(result, suppressions)

remaining_titles = {f.title for f in outcome.filtered_result.all_findings}

check(
    "active entry (finding_a) is filtered out",
    finding_a.title not in remaining_titles,
    f"remaining={remaining_titles}",
)
check(
    "expired entry (finding_b) is NOT filtered out (still shown)",
    finding_b.title in remaining_titles,
    f"remaining={remaining_titles}",
)
check(
    "finding_c (no suppression entry) is untouched",
    finding_c.title in remaining_titles,
    f"remaining={remaining_titles}",
)
check("active_count == 1", outcome.active_count == 1, f"got {outcome.active_count}")
check("expired_count == 1", outcome.expired_count == 1, f"got {outcome.expired_count}")
check(
    "unmatched_entries contains the nonexistent fingerprint",
    fp_nonexistent in outcome.unmatched_entries,
    f"got {outcome.unmatched_entries}",
)
check(
    "summary_line matches expected shape",
    outcome.summary_line() == "1 finding suppressed (1 active, 1 expired-and-shown)",
    f"got {outcome.summary_line()!r}",
)

print(f"  summary_line(): {outcome.summary_line()}")

print()
print("=== apply_suppressions: original result is not mutated ===")
check(
    "original result still has all 3 findings",
    len(result.all_findings) == 3,
    f"got {len(result.all_findings)}",
)

print()
print("=== apply_suppressions: --fail-on interaction (critical suppressed => highest_severity drops) ===")
finding_crit = make_finding("Critical RCE", severity="critical", category="rce")
crit_result = make_result({"rce_scanner": [finding_crit]})
fp_crit = fingerprint_for("rce_scanner", finding_crit)
crit_outcome = apply_suppressions(
    crit_result, [SuppressionEntry(fingerprint=fp_crit, reason="Accepted risk")]
)
check(
    "suppressed critical finding no longer appears in highest_severity",
    crit_outcome.filtered_result.highest_severity is None,
    f"got {crit_outcome.filtered_result.highest_severity!r}",
)

print()
print("=== load_suppressions: real file round-trip ===")
toml_content = f"""
[[suppressions]]
fingerprint = "{fp_a}"
reason = "Accepted risk -- ticket JIRA-1234"
added = "2026-08-18"
expires = "{next_year_str}"

[[suppressions]]
fingerprint = "{fp_b}"
reason = "Was fixed, entry now stale"
expires = "{yesterday_str}"
"""
with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
    f.write(toml_content)
    real_path = Path(f.name)

loaded = load_suppressions(real_path)
check("loaded 2 entries from real file", len(loaded) == 2, f"got {len(loaded)}")
check("first entry fingerprint matches", loaded[0].fingerprint == fp_a)
check("first entry is not expired", loaded[0].is_expired() is False)
check("second entry is expired", loaded[1].is_expired() is True)

print()
print(f"=== RESULTS: {PASS} passed, {FAIL} failed ===")
sys.exit(1 if FAIL else 0)
