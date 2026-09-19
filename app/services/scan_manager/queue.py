"""
Scan Manager -- Scan Queue Improvements (Claude 1 / Scan Engine &
Orchestration).

ARCHITECTURE.md section 6 (ADR-0003): single backend process, scans
run in-process via asyncio background tasks, no separate worker/queue
service in Phase 1. This gate is therefore a plain in-process FIFO
admission gate, not a new service -- it caps how many scans may be
RUNNING at once (`settings.SCAN_MAX_CONCURRENT_SCANS`) and reports
each waiting scan's position, without introducing Celery/Redis/a
separate worker or anything else that would widen the architecture.

A scan whose orchestration background task hasn't yet acquired a slot
stays in status PENDING (an existing status, unchanged meaning) --
"queued" is a queue_position being non-null on an otherwise-PENDING
scan, not a new status value.

Single-process caveat: identical to app/websocket/manager.py and
app/core/rate_limit.py -- this in-memory gate would need a shared
coordination store if the app were ever scaled to multiple worker
processes.
"""

import asyncio

from app.config.settings import get_settings


class ScanConcurrencyGate:
    def __init__(self) -> None:
        self._condition = asyncio.Condition()
        self._running: set[str] = set()
        self._queue_order: list[str] = []

    async def acquire(self, scan_id: str) -> None:
        """
        Blocks until fewer than `SCAN_MAX_CONCURRENT_SCANS` scans are
        running AND this scan is at the front of the FIFO queue.
        Settings are re-read on every wake-up (not captured once at
        construction time) so an operator can raise/lower the limit at
        runtime via config without restarting in-flight scans, and so
        tests that override settings per-test see the override take
        effect immediately.
        """
        async with self._condition:
            self._queue_order.append(scan_id)
            try:
                while True:
                    settings = get_settings()
                    if (
                        len(self._running) < settings.SCAN_MAX_CONCURRENT_SCANS
                        and self._queue_order[0] == scan_id
                    ):
                        break
                    await self._condition.wait()
            finally:
                # Reached even if this coroutine is cancelled while
                # waiting (e.g. a hard Stop on a still-queued scan) --
                # otherwise a cancelled waiter would be stuck at the
                # front of _queue_order forever, blocking every scan
                # behind it. Wake the remaining waiters so whichever
                # scan is now at the front gets re-checked instead of
                # sleeping until some other, unrelated release() fires.
                if scan_id in self._queue_order:
                    self._queue_order.remove(scan_id)
                    self._condition.notify_all()
            self._running.add(scan_id)

    async def release(self, scan_id: str) -> None:
        async with self._condition:
            self._running.discard(scan_id)
            self._condition.notify_all()

    def queue_position(self, scan_id: str) -> int | None:
        """1-indexed position, or None if not currently queued (already
        running, or never entered the gate)."""
        try:
            return self._queue_order.index(scan_id) + 1
        except ValueError:
            return None


# Singleton -- see module docstring for the single-process caveat.
scan_concurrency_gate = ScanConcurrencyGate()
