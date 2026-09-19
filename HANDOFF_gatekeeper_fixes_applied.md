# HANDOFF: Gatekeeper — Two Fixes Applied and Tier-1 Verified

Follow-up to `HANDOFF_gatekeeper_tier1_verification.md`. Applied and
verified by real execution the two highest-priority items from that
report's suggested plan (Finding #1, and the two-part Finding #6/#7).
Left Findings #2–5 and the 40 DB errors untouched, per the same report's
own priority ordering — not because they don't matter, but because
they're explicitly lower-urgency or out of this pass's scope.

## Fix A: SQLi boolean-based detection (Finding #1)

**One-line root cause, one-line fix.** `app/engine/scanners/
sqli_scanner.py`: `_BOOLEAN_TRUE` was `"1' OR '1'='1"` — an OR-style
payload that, by design, returns *more* rows than baseline. The
classifier (`_boolean_differential_indicator`) requires the TRUE probe
to *resemble* a control instead. Changed to `"1' AND '1'='1"`, which
actually satisfies what the classifier checks for. Both the constant's
own comment and the module docstring updated to explain the correction
and point at this report, rather than silently rewriting history.

**Verified by execution, not assumed:**
```
tests/unit/test_sqli_xss_scanners.py: 9 passed (was 8 passed, 1 failed)
```
including `test_boolean_only_injection_with_no_error_string_is_
reported_at_lower_confidence` — the exact regression test for the
exact false negative this whole fix exists to catch.

## Fix B: two test-infrastructure landmines (Finding #6 + #7)

**#7 — pytest-collection-crasher relocated.**
`tests/unit/cli/test_suppression_manual.py` (a standalone script with
a module-level `sys.exit()` that crashed pytest's entire collection
with an INTERNALERROR) moved to `tests/manual/suppression_manual_
check.py`, out of pytest's auto-collection path. Confirmed it still
runs standalone (`python3 tests/manual/suppression_manual_check.py`
→ 16/16 passed) and confirmed pytest no longer collects it
(`--collect-only` finds nothing under that name). `tests/unit/cli/
test_suppression.py` already covers equivalent ground as real pytest
tests, so nothing lost.

**#6 — `conftest.py`'s DB-stack imports made optional.**
The sqlalchemy/fastapi imports and every fixture that depends on them
(`test_engine`, `db_session`, `client`, `admin_user`, etc.) used to be
unconditional at module scope — meaning `pip install .[cli]` (this
project's own documented, scanner-only install command) followed by
`pytest tests/unit/` couldn't even *start* collecting, for any test,
scanner-related or not. Wrapped the DB-stack import in a `try/except
ImportError`, added `from __future__ import annotations` (needed so
the DB-fixture type hints referencing `AsyncEngine`/`AsyncSession`
don't themselves raise `NameError` at function-definition time when
the import was skipped), and added an explicit `pytest.skip(...)` at
the top of `test_engine` (every other DB fixture depends on it
transitively, so this one guard is sufficient for the whole chain) with
a clear reason instead of a crash.

**Verified by execution:** ran `pytest tests/unit/` (no `--ignore`
flags) end-to-end successfully — collection completes, all 557+26+40
tests run to a real result instead of aborting. (Did not additionally
verify the "DB stack genuinely uninstalled" skip path itself in this
sandbox, since sqlalchemy is installed here — that specific branch is
reasoned-through from the code, not executed. Low risk: it's a
standard try/except ImportError pattern, and the `test_engine` skip
guard was exercised structurally by confirming the fixture still
imports and defines correctly with `from __future__ import
annotations` in place.)

## Before/after, both fixes combined

```
Before: 27 failed, 556 passed, 40 errors  (and required --ignore to run at all)
After:  26 failed, 557 passed, 40 errors  (runs cleanly, no --ignore needed)
```

The 40 errors are unchanged and expected to be — they're a missing
live Postgres instance in this sandbox (confirmed root cause in the
prior report), unrelated to either fix here. The 26 remaining failures
are Findings #2–5 from the prior report (evidence-string test
mismatches, one IDOR instrumentation gap, a pre-existing TLS bug, two
untriaged CLI test failures) — deliberately left alone this pass.

## What's still open (unchanged from the prior report's plan)

- Findings #2–5 (lower priority, not urgent)
- The 40 DB-connectivity errors (needs a real Postgres or a SQLite
  test-fallback, explicitly deferred pending a decision on whether
  that's in scope right now)
- Everything Claude #7's own handoff and Claude #9's entire scope
  already flagged as outstanding, untouched by this pass
