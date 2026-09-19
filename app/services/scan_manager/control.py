"""
Scan Manager -- hard-stop support.

Distinguishes "Cancel" from "Stop" (Claude 1 / Scan Engine &
Orchestration):

- Cancel (POST /scans/{id}/cancel, pre-existing): sets
  `cancellation_requested`, checked between modules only -- a module
  that's already running is allowed to finish. Graceful.
- Stop (POST /scans/{id}/stop, new): same DB flag, PLUS immediately
  cancels the asyncio task currently executing the in-flight module
  (if any), so the scan halts without waiting for that module to
  finish or time out. Forceful.

This registry is how "stop" reaches the in-flight task: the
orchestrator registers the task it's awaiting for the current module
right before awaiting it, and unregisters it (success, failure, or
timeout) in a `finally`. `force_stop` looks the task up by scan_id and
cancels it directly.

Process-wide, in-memory, single-process singleton -- same pattern and
same limitation as app/websocket/manager.py and
app/core/rate_limit.py's limiters (ARCHITECTURE.md section 6: Phase 1
is a single backend process, no shared store). If the process is ever
scaled to multiple workers, a "stop" issued to a different worker than
the one running the scan would silently do nothing beyond the
graceful cancellation flag -- flagged here rather than hidden, same as
those other modules' own disclaimers.
"""

import asyncio

from app.core.logging import get_logger

logger = get_logger("app.scan_manager.control")


class ScanForceStopped(Exception):
    """
    Raised internally when a hard Stop cancels the in-flight module
    task. Deliberately NOT a subclass of asyncio.CancelledError -- it
    must survive being caught and re-raised across an `await`, and it
    must be distinguishable from the module-timeout path
    (app.engine.runner.run_one_module already turns a genuine
    asyncio.TimeoutError into a FAILURE ModuleResult; a forced stop is
    a different, scan-level outcome -- CANCELLED, not a failed module).
    """


class ScanControlRegistry:
    def __init__(self) -> None:
        self._active_module_tasks: dict[str, asyncio.Task] = {}

    def register(self, scan_id: str, task: asyncio.Task) -> None:
        self._active_module_tasks[scan_id] = task

    def unregister(self, scan_id: str) -> None:
        self._active_module_tasks.pop(scan_id, None)

    def force_stop(self, scan_id: str) -> bool:
        """
        Cancels the scan's in-flight module task, if one is currently
        registered. Returns whether a task was actually found and
        cancelled -- False just means there was nothing in-flight to
        forcefully interrupt right now (e.g. the scan is between
        modules, PENDING, or PAUSED); the caller still sets
        `cancellation_requested` regardless, so the scan stops at its
        next checkpoint either way.
        """
        task = self._active_module_tasks.get(scan_id)
        if task is None or task.done():
            return False
        task.cancel()
        logger.info("scan_force_stop_cancelled_active_module_task", extra={"scan_id": scan_id})
        return True


# Singleton -- see module docstring for the single-process caveat.
scan_control_registry = ScanControlRegistry()
