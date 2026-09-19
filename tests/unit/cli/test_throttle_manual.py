"""Manual test for RateLimiter -- stdlib only (no pytest available in
this sandbox; confirmed via `python3 -c "import pytest"` failing).
Run directly: python3 test_throttle_manual.py

GATEKEEPER NOTE (added during final round-2 integration): this file's
5 `async def test_*` functions had no `@pytest.mark.asyncio` marker.
Plain `pytest` (no plugin) does not await `async def` test functions
-- depending on pytest's version this either errors clearly or, worse,
silently marks the test "passed" without ever running its body/assert,
which would have made a broken RateLimiter invisible to CI. Fixed here
by adding the same `@pytest.mark.asyncio` marker already used
elsewhere in this test suite (see tests/unit/test_tls_scanner.py) --
consistent with existing convention rather than introducing a second
pattern (e.g. `asyncio_mode = "auto"`). This also means `pytest-asyncio`
must actually be installed for these to run -- added to
.github/workflows/cli.yml's install step; see
HANDOFF_cliB_integration.md for the full account of this bug and fix.
"""
import asyncio
import sys
import time

sys.path.insert(0, ".")

try:
    import pytest
except ImportError:
    # This file's own docstring promises "Run directly: python3
    # test_throttle_manual.py" as a fallback for a sandbox with no
    # pytest -- keep that working by falling back to a no-op decorator
    # so `@pytest.mark.asyncio` doesn't crash the direct-run path.
    # Under real pytest (with pytest-asyncio installed), the `import
    # pytest` above succeeds and the real marker is used instead.
    class _NoOpPytestStub:
        class mark:
            @staticmethod
            def asyncio(fn):
                return fn

    pytest = _NoOpPytestStub()

from app.cli.throttle import RateLimiter


async def measure_n_acquires(rps: float, n: int) -> float:
    limiter = RateLimiter(requests_per_second=rps)
    start = time.monotonic()
    for _ in range(n):
        await limiter.acquire()
    return time.monotonic() - start


@pytest.mark.asyncio
async def test_steady_rate():
    """N acquire() calls at R req/s should take ~(N-1)/R wall-clock."""
    rps = 10.0
    n = 6
    expected = (n - 1) / rps  # 0.5s
    elapsed = await measure_n_acquires(rps, n)
    tolerance = 0.15  # generous for a shared CI/sandbox scheduler
    ok = abs(elapsed - expected) <= tolerance
    print(
        f"[steady_rate] rps={rps} n={n} expected~={expected:.3f}s "
        f"actual={elapsed:.3f}s tolerance=+/-{tolerance}s -> "
        f"{'PASS' if ok else 'FAIL'}"
    )
    assert ok, f"expected ~{expected:.3f}s, got {elapsed:.3f}s"


@pytest.mark.asyncio
async def test_single_acquire_is_instant():
    """A single acquire() call should return near-instantly, not wait
    a full period for no reason."""
    limiter = RateLimiter(requests_per_second=1.0)  # 1s period
    start = time.monotonic()
    await limiter.acquire()
    elapsed = time.monotonic() - start
    ok = elapsed < 0.05
    print(f"[single_acquire] elapsed={elapsed:.4f}s -> {'PASS' if ok else 'FAIL'}")
    assert ok, f"first acquire() should be near-instant, took {elapsed:.4f}s"


@pytest.mark.asyncio
async def test_high_rate_barely_throttles():
    """Very high requests_per_second should barely slow things down."""
    rps = 10_000.0
    n = 50
    expected = (n - 1) / rps  # 0.0049s
    elapsed = await measure_n_acquires(rps, n)
    ok = elapsed < 0.1  # well under any reasonable "throttled" threshold
    print(
        f"[high_rate] rps={rps} n={n} expected~={expected:.5f}s "
        f"actual={elapsed:.5f}s -> {'PASS' if ok else 'FAIL'}"
    )
    assert ok, f"high rate should barely throttle, took {elapsed:.4f}s for {n} calls"


@pytest.mark.asyncio
async def test_concurrent_callers_serialize_evenly():
    """Multiple coroutines calling acquire() concurrently on the same
    limiter should still be spaced out, not all granted at once."""
    rps = 20.0
    n = 8
    limiter = RateLimiter(requests_per_second=rps)
    timestamps: list[float] = []

    async def worker():
        await limiter.acquire()
        timestamps.append(time.monotonic())

    start = time.monotonic()
    await asyncio.gather(*(worker() for _ in range(n)))
    timestamps.sort()
    gaps = [t2 - t1 for t1, t2 in zip(timestamps, timestamps[1:])]
    min_gap = min(gaps)
    expected_gap = 1.0 / rps
    # allow some scheduler slack but confirm callers were genuinely
    # spaced out, not all released together
    ok = min_gap >= expected_gap * 0.5
    total = timestamps[-1] - start
    print(
        f"[concurrent] rps={rps} n={n} min_gap={min_gap:.4f}s "
        f"expected_gap~={expected_gap:.4f}s total={total:.3f}s -> "
        f"{'PASS' if ok else 'FAIL'}"
    )
    assert ok, f"concurrent callers were not evenly spaced: min_gap={min_gap:.4f}s"


@pytest.mark.asyncio
async def test_invalid_rate_rejected():
    for bad in (0, -1, -5.5):
        try:
            RateLimiter(requests_per_second=bad)
            print(f"[invalid_rate] rps={bad} -> FAIL (no error raised)")
            raise AssertionError(f"expected ValueError for rps={bad}")
        except ValueError:
            print(f"[invalid_rate] rps={bad} -> PASS (ValueError raised)")


async def main():
    await test_single_acquire_is_instant()
    await test_steady_rate()
    await test_high_rate_barely_throttles()
    await test_concurrent_callers_serialize_evenly()
    await test_invalid_rate_rejected()
    print("\nALL CHECKS PASSED")


if __name__ == "__main__":
    asyncio.run(main())
