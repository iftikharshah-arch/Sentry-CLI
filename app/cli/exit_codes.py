"""
CI exit-code logic (--fail-on) -- CLI expansion, Prompt 4 Part B.

`determine_exit_code` is a pure function over an already-completed
`CLIScanResult`; it reuses `CLIScanResult.highest_severity` (models.py)
rather than reimplementing the severity ordering here.

## Exit code contract

  0 -- scan ran and either found nothing at/above `fail_on`'s threshold,
       or `fail_on` was None (the default).
  1 -- scan ran and found something at/above `fail_on`'s threshold.
  2 -- usage error: `fail_on` was given but isn't a recognized severity.
  3 -- every module failed to run (see below) -- distinct from 0 in
       both cases, regardless of `fail_on`.

## Why `fail_on=None` defaults to exit 0 regardless of findings

A scanner that always exits non-zero the moment it finds anything --
even a single "info"-level finding -- gets its CI check disabled by
the first team that gets tired of a permanently-red pipeline. Making
"fail the build" opt-in (via an explicit `--fail-on`) is what keeps
the exit code meaningful enough that teams actually leave it wired
into CI instead of silencing it with `|| true`.

## Why "every module failed" can't look like "scanned cleanly"

`CLIScanResult.highest_severity` returns `None` both when the scan
genuinely found nothing (a real, positive result) and when the scan
never produced any real findings because every module errored out
before it could look (a negative result -- the target wasn't actually
assessed). Collapsing those into the same exit code (0) would let a
broken scan pass a CI gate silently, which defeats the entire purpose
of having a CI exit code. So this check runs first, before the
`fail_on` comparison, and short-circuits to exit code 3 whenever
`module_results` is non-empty and *every* result's status is
`ModuleStatus.FAILURE` -- independent of whether `fail_on` was given
at all. (An empty `module_results` list, e.g. from a hand-built
`CLIScanResult` in a test, is not treated as "all failed" -- there's
nothing to have failed. That case falls through to the normal
`fail_on` logic, i.e. exit 0 when `fail_on` is None.)
"""

from __future__ import annotations

from app.cli.models import CLIScanResult
from app.engine.scanners.base import ModuleStatus

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

EXIT_OK = 0
EXIT_THRESHOLD_MET = 1
EXIT_USAGE_ERROR = 2
EXIT_SCAN_FAILED = 3


class ExitCodeUsageError(ValueError):
    """Raised when `fail_on` isn't a recognized severity name."""


def _all_modules_failed(result: CLIScanResult) -> bool:
    if not result.module_results:
        return False
    return all(m.status == ModuleStatus.FAILURE for m in result.module_results)


def determine_exit_code(result: CLIScanResult, fail_on: str | None) -> int:
    """Return the process exit code for `scan` given `result` and `--fail-on`.

    Raises ExitCodeUsageError if `fail_on` is given but not one of
    "info"/"low"/"medium"/"high"/"critical" -- callers (main.py) should
    catch this the same way they already handle an unknown --format,
    i.e. echo the message to stderr and `typer.Exit(code=2)` (this
    module exposes EXIT_USAGE_ERROR = 2 so that mapping stays explicit
    rather than a magic number in two places).
    """
    if fail_on is not None and fail_on not in _SEVERITY_ORDER:
        raise ExitCodeUsageError(
            f"Unknown --fail-on severity '{fail_on}'. Must be one of: {', '.join(_SEVERITY_ORDER)}"
        )

    if _all_modules_failed(result):
        return EXIT_SCAN_FAILED

    if fail_on is None:
        return EXIT_OK

    highest = result.highest_severity
    if highest is None:
        return EXIT_OK

    if _SEVERITY_ORDER.index(highest) >= _SEVERITY_ORDER.index(fail_on):
        return EXIT_THRESHOLD_MET

    return EXIT_OK
