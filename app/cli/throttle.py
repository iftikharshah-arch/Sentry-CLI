"""Reusable request rate limiter for scanner modules -- app/cli/throttle.py.

SCOPE (read this before wiring it in anywhere): this throttles requests
*within* a single module's own request loop (e.g. directory_scanner
firing hundreds of path guesses, port_scanner sweeping many ports).
It has nothing to do with, and must not be used to justify, running
multiple scanner *modules* concurrently against each other --
app/engine/runner.py runs modules one at a time, sequentially, on
purpose (later modules read earlier modules' results via
context.prior_results, a deliberate dependency chain -- see round 1's
HANDOFF_cli_integration.md "runner.py question" section). This file
does not touch runner.py's module loop at all.

Pure asyncio/time, stdlib only -- no new dependency.
"""

from __future__ import annotations

import asyncio
import time


class RateLimiter:
    """Caps how fast a caller can proceed, via repeated `await acquire()`.

    Algorithm: a token bucket with a fixed capacity of exactly 1 token
    (i.e. no bursting) -- not the classic multi-token bucket some
    rate-limiter implementations use. Chosen deliberately: this
    limiter's job is to protect a real, possibly production target
    from being hammered, and a burst allowance is exactly the failure
    mode that matters most right at the start of a request-heavy
    module (e.g. a directory brute-forcer's first N requests going out
    back-to-back before throttling "kicks in"). A strict single-token
    bucket enforces the requests_per_second ceiling starting from the
    very first request pair, with no burst tolerance at all.

    Behavior when a caller falls behind schedule (e.g. did slow work
    between acquire() calls for unrelated reasons): the next allowed
    time is rebased from the current moment rather than left at its
    original scheduled slot. This means the limiter never "catches
    up" by allowing a burst to make up for lost time -- it simply
    enforces "at least 1/requests_per_second seconds since the last
    acquire() actually returned," which is the leaky-bucket framing of
    the same behavior. Documenting both framings since token-bucket
    and leaky-bucket largely coincide at capacity=1; "token bucket,
    capacity 1" is the more precise description of what's implemented
    below.

    Thread-safety: not applicable (single asyncio event loop). Safe
    for concurrent `await acquire()` calls from multiple coroutines on
    the same loop -- an `asyncio.Lock` serializes the scheduling
    decision so concurrent callers still get serialized, evenly spaced
    turns rather than a race where more than one thinks it's clear to
    go.
    """

    def __init__(self, requests_per_second: float) -> None:
        if requests_per_second <= 0:
            raise ValueError(
                f"requests_per_second must be > 0, got {requests_per_second!r}"
            )
        self._interval = 1.0 / requests_per_second
        self._lock = asyncio.Lock()
        # Monotonic-clock timestamp of the earliest time the *next*
        # acquire() is allowed to return. None means "no acquire() has
        # ever been granted yet" -- the very first call always returns
        # immediately, per the "single acquire() should return near-
        # instantly" requirement.
        self._next_allowed_at: float | None = None

    async def acquire(self) -> None:
        """Blocks (awaits) until it's OK to send the next request."""
        async with self._lock:
            now = time.monotonic()

            if self._next_allowed_at is None:
                # First-ever call: nothing to wait for. Schedule the
                # *next* caller's earliest allowed time from now.
                self._next_allowed_at = now + self._interval
                return

            wait_for = self._next_allowed_at - now
            if wait_for > 0:
                await asyncio.sleep(wait_for)
                # Advance from the scheduled slot, not from "now" --
                # this is what keeps steady-state spacing exactly
                # 1/requests_per_second apart when the caller is
                # keeping pace.
                self._next_allowed_at += self._interval
            else:
                # We were already past the scheduled slot (caller was
                # doing something slower than the rate limit between
                # acquire() calls) -- rebase from now instead of
                # letting the "debt" grant a burst later.
                self._next_allowed_at = time.monotonic() + self._interval
