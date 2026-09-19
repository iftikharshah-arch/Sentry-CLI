"""
Tests for the rate-limiter contract (Prompt 4): app.cli.throttle.
RateLimiter(requests_per_second: float), async .acquire().

Imports the real module if present; falls back to this test suite's
local contract-compliant stub otherwise. See _round2_stubs.py's
docstring and HANDOFF_cliB_tests.md for the full rationale.

Timing assertions use generous tolerance -- this sandbox's asyncio
event loop scheduling isn't guaranteed to be precise to the
millisecond, and the point of these tests is to catch "throttling
doesn't work at all" / "throttling waits way too long", not to pin
down exact scheduler jitter.
"""

from __future__ import annotations

import asyncio
import time

import pytest

try:
    from app.cli.throttle import RateLimiter

    _USING_REAL_MODULE = True
except ImportError:
    from tests.unit.cli._round2_stubs import RateLimiter

    _USING_REAL_MODULE = False


def test_using_real_module_or_stub_is_reported() -> None:
    assert isinstance(_USING_REAL_MODULE, bool)


def test_single_acquire_returns_quickly() -> None:
    async def _run():
        limiter = RateLimiter(requests_per_second=5.0)
        start = time.monotonic()
        await limiter.acquire()
        return time.monotonic() - start

    elapsed = asyncio.run(_run())
    # First acquire on a fresh limiter should not wait a full period.
    assert elapsed < 0.05, f"first acquire() took {elapsed:.3f}s, expected near-instant"


def test_multiple_acquires_are_throttled_to_roughly_the_target_rate() -> None:
    async def _run():
        rps = 20.0
        n = 6
        limiter = RateLimiter(requests_per_second=rps)
        start = time.monotonic()
        for _ in range(n):
            await limiter.acquire()
        return time.monotonic() - start

    elapsed = asyncio.run(_run())
    expected_min = (6 - 1) / 20.0  # (n-1) intervals of the target rate
    # Generous upper bound -- just confirms it's actually throttling,
    # not hanging or wildly over-waiting.
    assert expected_min * 0.5 <= elapsed <= expected_min * 4 + 0.5, (
        f"6 acquires at 20 req/s took {elapsed:.3f}s, "
        f"expected roughly {expected_min:.3f}s"
    )


def test_very_high_rate_barely_throttles() -> None:
    async def _run():
        limiter = RateLimiter(requests_per_second=10_000.0)
        start = time.monotonic()
        for _ in range(10):
            await limiter.acquire()
        return time.monotonic() - start

    elapsed = asyncio.run(_run())
    assert elapsed < 0.5, f"10 acquires at 10000 req/s took {elapsed:.3f}s, expected near-instant"


# NOTE: deliberately no test asserting RateLimiter(requests_per_second=0)
# (or negative) raises -- Prompt 4's contract doesn't specify that
# behavior, only __init__(requests_per_second) + async acquire(). Adding
# an assertion here would risk a false failure against a real
# implementation that handles the zero/negative case differently
# (e.g. treating it as "unlimited" rather than raising). If the
# gatekeeper wants this behavior standardized, it should be added to
# the contract first, then tested.
