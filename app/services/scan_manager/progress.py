"""
Scan Manager -- Live Scan Progress metrics (Claude 1 / Scan Engine &
Orchestration).

`elapsed_seconds` and `eta_seconds` are computed here rather than
stored, and computed the SAME way whether they're read from a live WS
broadcast or a GET /scans/{id} poll -- ARCHITECTURE.md section 5's "WS
is a notification layer, not the source of truth" means both paths
must agree, or a client that falls back to polling after a dropped
connection would see numbers jump.

ETA is intentionally a rough estimate, not a promise: it assumes each
remaining module takes about as long as the average of the modules
that have already finished. With only 13 modules and highly variable
per-module work (a port scan vs. a single HTTP header fetch), this
will be noisy early in a scan and settle down as more modules
complete -- disclosed here rather than presented as more precise than
it is.
"""

from dataclasses import dataclass
from datetime import datetime, timezone

from app.models.scan import Scan
from app.models.scan_module import ScanModule
from app.engine.scanners.registry import MODULE_EXECUTION_ORDER

_TOTAL_MODULES = len(MODULE_EXECUTION_ORDER)


@dataclass
class ProgressMetrics:
    modules_completed: int
    modules_total: int
    elapsed_seconds: int | None
    eta_seconds: int | None


def compute_progress_metrics(scan: Scan, modules: list[ScanModule]) -> ProgressMetrics:
    """
    Requires `modules` to already be loaded (e.g. via the eager-loaded
    relationship on a Scan fetched through
    ScanRepository.get_with_detail) -- never call this with a Scan whose
    `.modules` hasn't been eagerly loaded; accessing that relationship
    lazily inside an async session raises MissingGreenlet (the same
    hazard ScanRepository.get_with_detail's own docstring documents for
    findings/cve_links). Callers that only need elapsed time and don't
    already have modules loaded should call `compute_elapsed_seconds`
    directly instead.
    """
    modules_completed = sum(1 for m in modules if m.status in ("COMPLETED", "FAILED", "SKIPPED"))

    elapsed_seconds = compute_elapsed_seconds(scan)
    eta_seconds = _compute_eta_seconds(scan, modules, modules_completed)

    return ProgressMetrics(
        modules_completed=modules_completed,
        modules_total=_TOTAL_MODULES,
        elapsed_seconds=elapsed_seconds,
        eta_seconds=eta_seconds,
    )


def compute_elapsed_seconds(scan: Scan) -> int | None:
    if scan.started_at is None:
        return None

    end = scan.completed_at or datetime.now(timezone.utc)
    raw_seconds = (end - scan.started_at).total_seconds()

    # A scan currently PAUSED has an open-ended pause in progress that
    # hasn't been folded into total_paused_seconds yet (that happens on
    # resume) -- subtract it live so elapsed time doesn't keep ticking
    # up while paused.
    in_progress_pause_seconds = 0.0
    if scan.status == "PAUSED" and scan.paused_at is not None:
        in_progress_pause_seconds = (datetime.now(timezone.utc) - scan.paused_at).total_seconds()

    active_seconds = raw_seconds - (scan.total_paused_seconds or 0) - in_progress_pause_seconds
    return max(0, round(active_seconds))


def eta_seconds_from_durations(durations: list[float], remaining: int) -> int | None:
    """
    Integration fix (Claude C's QA sweep found `orchestrator.py` has
    imported this name since before this pass; it never existed here).

    This is genuinely NOT the same shape as `_compute_eta_seconds`
    below, so this isn't a rename -- `orchestrator.py`'s actual call
    sites (`eta_seconds_from_durations(completed_module_durations,
    _TOTAL_MODULES - completed_count)`) pass an already-built
    `list[float]` of per-module durations and an already-computed
    `remaining` count directly, not a `Scan`/`list[ScanModule]` pair
    to derive those from -- orchestrator.py builds
    `completed_module_durations` incrementally as each module finishes
    during a live run, which is cheaper than re-deriving it from
    `modules` on every broadcast tick the way `_compute_eta_seconds`
    does for the poll/WS-reconciliation path below.

    Core arithmetic extracted from `_compute_eta_seconds` so both
    callers share one implementation rather than drifting: average
    completed-module duration times modules remaining, or None if
    there's not yet enough data for even a rough estimate.
    """
    if remaining <= 0:
        return 0
    if not durations:
        return None
    average_seconds = sum(durations) / len(durations)
    return round(average_seconds * remaining)


def _compute_eta_seconds(scan: Scan, modules: list[ScanModule], modules_completed: int) -> int | None:
    if scan.status in ("COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"):
        return 0
    if scan.status in ("PENDING", "SCHEDULED", "PAUSED"):
        # Nothing is actively running to extrapolate from (PAUSED: the
        # clock is intentionally stopped; PENDING/SCHEDULED: it hasn't
        # started).
        return None

    remaining = _TOTAL_MODULES - modules_completed

    durations = [
        (m.completed_at - m.started_at).total_seconds()
        for m in modules
        if m.status in ("COMPLETED", "FAILED") and m.started_at is not None and m.completed_at is not None
    ]
    return eta_seconds_from_durations(durations, remaining)
