# Task 02 Scan Completion and Typed Failures

## Goal

Make an incomplete scan visible and machine-readable when a selected module fails or times out.

## You own

- `app/engine/scanners/base.py`
- `app/engine/runner.py`
- `app/cli/models.py`
- `app/cli/formatters/json_formatter.py`
- Direct unit tests for these files.

## Required behavior

1. Add a small backward-compatible completion state that distinguishes complete, partial, failed, and cancelled where the current CLI architecture can prove each state.
2. A timeout/failure must retain module name, safe message, error kind, and whether retry is appropriate; never retain a traceback by default.
3. JSON output must prominently contain the top-level completion state and a list/count of failed modules.
4. Do not claim cancelled unless the current code has direct cancellation evidence.
5. Preserve existing module result fields and formatter compatibility as far as possible.

## Do not

- Modify scanner detection logic.
- Add database migrations or API changes.
- Catch `BaseException` or hide interrupts.

## Verification

Add a focused synthetic runner test with a timed-out or failed module and run it with existing runner/model/JSON formatter tests.

## Handoff

Create `HANDOFF_public_readiness_02.md` documenting output-schema changes and compatibility risk.
