"""
Engine extraction, Phase 2 (Claude B).

Standalone module-execution loop, extracted from
`app/services/scan_manager/orchestrator.py`'s `_run_orchestration_inner`
loop (the `for order_index, module_name in
enumerate(MODULE_EXECUTION_ORDER): ...` block) and its two static
helpers `_run_module_with_timeout` / `_run_module_as_cancellable_task`.
See HANDOFF_engine_phase2.md for the exact line-range mapping and what
Claude C still needs to do to make orchestrator.py consume this instead
of containing its own copy of the loop.

## Boundary (the entire point of this phase)

This file imports ONLY `app.engine.scanners` / `app.engine.security` --
zero `app.db`, `app.api`, `app.models`, `app.repositories`, SQLAlchemy,
FastAPI, or WebSocket imports, and (deliberately) no `app.config`
import either, even though that module itself has no DB/web
dependencies -- the point is that this file has no reason to know
about the web app's configuration surface at all. A per-module timeout
is a parameter with a local default, not something read from settings
here; the caller (orchestrator.py) is responsible for passing
`settings.SCAN_MODULE_TIMEOUT_SECONDS` in.

This module knows nothing about `scan_id`, persistence, WebSocket
broadcasting, or metrics. Anything in the original loop that touched
those is intentionally NOT here:

- `scan_control_registry` / `ScanForceStopped` hard-stop wiring (needs
  `scan_id` and a DB-aware control registry)
- the pause/cancel checkpoint against `scan.pause_requested` /
  `scan.cancellation_requested` (needs the DB-backed `Scan` row)
- creating/updating `ScanModule` rows, `Finding` rows, WS broadcasts,
  Prometheus metrics (`SCAN_MODULE_OUTCOMES`,
  `FINDING_VERIFICATION_OUTCOMES`)
- CVE correlation / risk scoring (orchestrator §3 steps that run AFTER
  the loop, not part of it)

A caller that wants hard-stop/pause/cancel semantics gets them by
driving this async generator from an outer, cancellable asyncio task,
exactly as `_run_module_as_cancellable_task` used to layer that
behavior around `_run_module_with_timeout` -- that layering now
happens one level up (in orchestrator.py), around `run_scan()`,
instead of inside it.
"""

from __future__ import annotations

import asyncio
from typing import AsyncIterator, Awaitable, Callable

from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext
from app.engine.scanners.registry import MODULE_EXECUTION_ORDER, REGISTRY

# Matches orchestrator.py's historical default for
# settings.SCAN_MODULE_TIMEOUT_SECONDS (see app/api/v1/scans.py's
# docstrings referencing "default 60s"). A caller with real settings
# access should always pass its own `timeout` explicitly; this is only
# a sane fallback for direct/standalone use of this module.
DEFAULT_MODULE_TIMEOUT_SECONDS = 60

# (module_name, completed_count, total_count) -> Awaitable[None].
# Awaited immediately BEFORE a module starts, completed_count being the
# number of modules already finished (so the first call is
# (first_module, 0, total)). Deliberately narrower than
# ScanContext.report_progress/report_detail -- this is module-
# granularity only. A caller that wants sub-progress or per-observation
# detail still sets those directly on `context` before calling
# run_scan(), same as orchestrator.py does today.
OnProgress = Callable[[str, int, int], Awaitable[None]]


async def run_one_module(
    module_name: str,
    context: ScanContext,
    *,
    timeout: float = DEFAULT_MODULE_TIMEOUT_SECONDS,
) -> ModuleResult:
    """
    Run a single registered module by name, bounded by `timeout`.

    Extracted from orchestrator.py's `_run_module_with_timeout`
    (a `@staticmethod` there taking an already-resolved `scanner`
    instance), generalized to take a `module_name` and resolve it
    against `REGISTRY` itself. Unlike the original loop -- which
    special-cased `REGISTRY.get(module_name) is None` inline as a
    `scan_module_row.status = "SKIPPED"` DB write -- this function has
    no DB-status concept to skip to, so an unregistered module name
    returns a real `ModuleResult` with `status=ModuleStatus.FAILURE`
    and an explanatory `error_message`, using the exact same message
    text the orchestrator used ("'{module_name}' has no implementation
    registered yet.") so a caller that wants "SKIPPED" semantics can
    still pattern-match on that string if it chooses to.

    Never raises for an ordinary module failure or timeout -- matches
    SCAN_MANAGER.md §8 ("a module must never crash the whole scan
    process"): both `asyncio.TimeoutError` and any other `Exception`
    from `scanner.run(context)` are caught and turned into a
    `ModuleResult(status=ModuleStatus.FAILURE, ...)`.
    """
    scanner = REGISTRY.get(module_name)
    if scanner is None:
        return ModuleResult(
            module_name=module_name,
            status=ModuleStatus.FAILURE,
            error_message=f"'{module_name}' has no implementation registered yet.",
            error_kind="unregistered_module",
            retryable=False,
            summary="Module could not be started because it is not registered.",
        )

    try:
        return await asyncio.wait_for(scanner.run(context), timeout=timeout)
    except asyncio.TimeoutError:
        return ModuleResult(
            module_name=scanner.name,
            status=ModuleStatus.FAILURE,
            error_message=f"Module timed out after {timeout}s.",
            error_kind="timeout",
            retryable=True,
            summary="Module timed out before completing.",
        )
    except Exception as exc:  # noqa: BLE001 -- SCAN_MANAGER.md §8: a module must never crash the whole scan process
        # Exception type is retained for diagnostics; the message is capped so
        # target-controlled error text cannot become an unbounded report field.
        return ModuleResult(
            module_name=scanner.name,
            status=ModuleStatus.FAILURE,
            error_message=str(exc)[:500],
            error_kind="module_exception",
            retryable=False,
            summary="Module failed before completing.",
        )


async def run_scan(
    context: ScanContext,
    on_progress: OnProgress | None = None,
    *,
    timeout: float = DEFAULT_MODULE_TIMEOUT_SECONDS,
    modules_to_run: set[str] | frozenset[str] | None = None,
) -> AsyncIterator[ModuleResult]:
    """
    Walk `MODULE_EXECUTION_ORDER`, running each selected module against
    `context` in order, yielding each `ModuleResult` as it completes.

    Extracted from orchestrator.py's `_run_orchestration_inner` module
    loop, stripped down to exactly the engine-owned part: resolve the
    next module, run it bounded by `timeout`, record its result into
    `context.prior_results` (so later modules in the same run see
    earlier modules' output -- the one piece of state this function
    mutates), and yield it. Everything else that loop did (pause/cancel
    checkpoints, `ScanModule`/`Finding` persistence, WS broadcasts,
    metrics, hard-stop cancellation) is the caller's responsibility;
    see the module docstring above for the full list and why.

    If `on_progress` is given, it is awaited with
    `(module_name, completed_count, total_count)` immediately before
    each module starts.

    ## `modules_to_run` -- true skip-before-run (Prompt 8)

    `None` (the default) runs every module in `MODULE_EXECUTION_ORDER`,
    exactly as before this parameter existed -- every existing caller
    that doesn't pass it (orchestrator.py in particular) is completely
    unaffected.

    When given, only modules whose name is IN `modules_to_run` are
    actually executed: `run_one_module` is never called for anything
    else, so an excluded module sends zero requests, appears nowhere in
    `context.prior_results`, and is never yielded. This replaces the
    previous design (module_selection.py's `resolve_modules` computing
    the right subset, but the CLI applying it as a post-hoc filter over
    results from a full run of all 23 modules) with the real thing --
    see `app/cli/module_selection.py`'s docstring for why post-hoc
    filtering was the wrong shape and HANDOFF_cli_integration.md's
    "runner.py question" section for the history of that decision.

    `total` (the third value passed to `on_progress`) is
    `len(modules_to_run)` when given, not the full registry size, so a
    progress bar reflects the real amount of work about to happen
    rather than counting against modules that will never run.

    ## Interaction with `context.prior_results`

    A module later in `MODULE_EXECUTION_ORDER` that reads an earlier
    module's output via `context.prior_results.get(other_module_name)`
    will get `None` if that earlier module was excluded by
    `modules_to_run`, exactly as if that module had failed to run for
    any other reason. This function does NOT run an excluded module
    anyway just because something later would have consumed its
    output, and does NOT synthesize a placeholder result for it.
    Every current reader of `prior_results` already treats a missing
    entry as "that module's output isn't available" and degrades
    accordingly (see idor_scanner.py, csrf_scanner.py, ssrf_scanner.py,
    xxe_scanner.py, insecure_deserialization_scanner.py,
    service_scanner.py, command_injection_scanner.py -- all use
    `.get()` and explicitly handle `None`), so this is a real, already-
    supported degradation path, not a new failure mode being
    introduced here. A caller who wants `--modules xxe_scanner` to
    also get the directory-listing context XXE's own detection quality
    depends on should pass `directory_scanner` in `modules_to_run` too
    -- that's a caller-level choice, not something this function can
    infer.
    """
    module_names = (
        [name for name in MODULE_EXECUTION_ORDER if name in modules_to_run]
        if modules_to_run is not None
        else MODULE_EXECUTION_ORDER
    )
    total = len(module_names)
    for completed_count, module_name in enumerate(module_names):
        if on_progress is not None:
            await on_progress(module_name, completed_count, total)

        result = await run_one_module(module_name, context, timeout=timeout)
        context.prior_results[module_name] = result
        yield result
