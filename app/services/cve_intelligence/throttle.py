"""
Outbound call throttle -- CVE_CORRELATION.md section 7.

Distinct from app/core/rate_limit.py (which rejects inbound requests
to OUR api). This paces OUR OWN outbound calls to NVD/CIRCL so we stay
under their rate limits, and backs off (exponential, capped) on a
429 rather than immediately falling through to the next source.
"""

import asyncio
import time


class AsyncThrottle:
    """Enforces a minimum delay between successive calls through it."""

    def __init__(self, min_interval_seconds: float) -> None:
        self.min_interval_seconds = min_interval_seconds
        self._lock = asyncio.Lock()
        self._last_call_at: float | None = None

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            if self._last_call_at is not None:
                elapsed = now - self._last_call_at
                remaining = self.min_interval_seconds - elapsed
                if remaining > 0:
                    await asyncio.sleep(remaining)
            self._last_call_at = time.monotonic()

    def set_rate(self, min_interval_seconds: float) -> None:
        """Allows nvd_client to widen/narrow the interval once it knows whether an API key is configured."""
        self.min_interval_seconds = min_interval_seconds


async def backoff_sleep(attempt: int, *, base_seconds: float = 1.0, cap_seconds: float = 30.0) -> None:
    """
    Exponential backoff on a 429, capped. attempt is 0-indexed (first
    retry = attempt 0). No jitter added -- CVE_CORRELATION.md doesn't
    call for it and this is low-volume traffic (per-scan technology
    lookups, not a high-throughput client), so thundering-herd concerns
    that jitter usually addresses don't really apply here.
    """
    delay = min(base_seconds * (2 ** attempt), cap_seconds)
    await asyncio.sleep(delay)
