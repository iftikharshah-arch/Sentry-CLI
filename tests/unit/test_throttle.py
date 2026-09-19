"""
Tests for app/services/cve_intelligence/throttle.py.

IMPORTANT: this logic was genuinely live-tested during development
(timing assertions on real asyncio.sleep behavior, confirmed via a
manual script) but that verification was never captured as a
persisted test file until now -- caught during a coverage audit. The
test cases below are copied directly from that original manual
verification.
"""

import time

import pytest

from app.services.cve_intelligence.throttle import AsyncThrottle, backoff_sleep


class TestAsyncThrottle:
    @pytest.mark.asyncio
    async def test_enforces_minimum_interval_between_calls(self):
        throttle = AsyncThrottle(min_interval_seconds=0.1)

        start = time.monotonic()
        for _ in range(3):
            await throttle.wait()
        elapsed = time.monotonic() - start

        # First call is immediate, then 2 waits of ~0.1s each -> ~0.2s total.
        assert 0.15 < elapsed < 0.35

    @pytest.mark.asyncio
    async def test_serializes_concurrent_callers(self):
        import asyncio

        throttle = AsyncThrottle(min_interval_seconds=0.05)

        start = time.monotonic()
        await asyncio.gather(*(throttle.wait() for _ in range(5)))
        elapsed = time.monotonic() - start

        assert 0.15 < elapsed < 0.35

    @pytest.mark.asyncio
    async def test_set_rate_changes_subsequent_interval(self):
        throttle = AsyncThrottle(min_interval_seconds=0.2)
        throttle.set_rate(0.05)

        start = time.monotonic()
        for _ in range(3):
            await throttle.wait()
        elapsed = time.monotonic() - start

        # Should use the NEW rate (0.05s), not the original 0.2s.
        assert elapsed < 0.2


class TestBackoffSleep:
    @pytest.mark.asyncio
    async def test_backoff_grows_exponentially(self):
        start = time.monotonic()
        await backoff_sleep(0, base_seconds=0.05, cap_seconds=1.0)
        elapsed_attempt_0 = time.monotonic() - start

        start = time.monotonic()
        await backoff_sleep(2, base_seconds=0.05, cap_seconds=1.0)
        elapsed_attempt_2 = time.monotonic() - start

        assert elapsed_attempt_2 > elapsed_attempt_0 * 3

    @pytest.mark.asyncio
    async def test_backoff_respects_cap(self):
        start = time.monotonic()
        await backoff_sleep(10, base_seconds=1.0, cap_seconds=0.1)
        elapsed = time.monotonic() - start

        # Without the cap, attempt=10 would be base * 2^10 = 1024s.
        # With cap_seconds=0.1, it should be capped near 0.1s.
        assert elapsed < 0.3
