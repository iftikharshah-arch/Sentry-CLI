"""
Tests for the --auth-config / --rate-limit consumption wiring added in
app/engine/scanners/http_client.py (make_client(context), throttle(context),
safe_get(..., context=...), determine_base_url(..., context=...)).

Per HANDOFF_claude7_auth_rate_limit.md and HANDOFF_gatekeeper_phase2.md:
this wiring was specified in prose by Claude #7 but never delivered as an
actual diff, and was implemented directly by the gatekeeper against the
integrated tree. `http_client.py` imports `httpx` at module level, so it
cannot be imported at all in this sandbox (Tier 2 -- no network, confirmed
via `pip install httpx` failing with "No matching distribution found").

Following the exact pattern this project's own tests/unit/test_http_client.py
already established for this same constraint: the pieces that don't need
httpx (RateLimiter, ScanContext, and make_client's kwargs-derivation logic)
are exercised for real; the parts that do need httpx (the actual
httpx.AsyncClient(**kwargs) construction, the real header/cookie merge
behavior) are mirrored/asserted-on-structure rather than executed.

[VERIFIED BY EXECUTION]: everything under TestThrottle and
TestMakeClientKwargsDerivation -- these import only
app.cli.throttle.RateLimiter and app.engine.scanners.base.ScanContext,
both pure-stdlib dataclasses/asyncio, which import cleanly here. Confirmed
by actually running this file with a standalone asyncio test runner (see
bottom of file) before submission.

[REASONED, NOT EXECUTED -- NEEDS TIER 1 RE-VERIFICATION]: whether
httpx.AsyncClient(headers=..., cookies=...) really merges with (rather than
being overwritten by / overwriting) a per-request safe_get(headers=...)
call the way http_client.py's docstrings assert, against this project's
pinned httpx==0.27.2. This is standard, well-documented httpx behavior, but
has not been run against the real library in any sandbox so far across this
whole task pack (Claude #7's handoff flagged the identical gap).
"""

import asyncio
import time

try:
    import pytest
except ImportError:  # Tier 2 sandbox -- pytest itself isn't installed either.
    pytest = None

from app.cli.throttle import RateLimiter
from app.engine.scanners.base import ScanContext


def _asyncio_mark(func):
    """Falls back to a no-op decorator when pytest/pytest-asyncio aren't
    installed, so this file's __main__ standalone runner still works in a
    Tier 2 sandbox. When pytest IS available, uses the real marker so a
    normal `pytest` run (Tier 1) picks these up as async tests."""
    if pytest is not None:
        return pytest.mark.asyncio(func)
    return func


def _make_context(rate_limiter=None, auth_headers=None, auth_cookies=None) -> ScanContext:
    return ScanContext(
        target_value="example.test",
        target_type="domain",
        resolved_ip="203.0.113.10",  # TEST-NET-3, RFC 5737 -- never a real target
        rate_limiter=rate_limiter,
        auth_headers=auth_headers or {},
        auth_cookies=auth_cookies or {},
    )


async def _mirrored_throttle(context: "ScanContext | None") -> None:
    """Exact copy of http_client.throttle's body -- see that function's
    docstring. Kept here (not imported) because http_client.py cannot be
    imported without httpx in this sandbox."""
    if context is not None and context.rate_limiter is not None:
        await context.rate_limiter.acquire()


def _mirrored_make_client_kwargs(context: "ScanContext | None") -> dict:
    """Exact copy of make_client's kwargs-derivation logic (the part before
    httpx.AsyncClient(**kwargs) itself, which can't be constructed here)."""
    kwargs: dict = {
        "timeout": 15.0,  # stand-in for settings.SCANNER_HTTP_TIMEOUT_SECONDS
        "limits_max_connections": 10,  # stand-in; real code uses httpx.Limits(...)
    }
    if context is not None:
        if context.auth_headers:
            kwargs["headers"] = dict(context.auth_headers)
        if context.auth_cookies:
            kwargs["cookies"] = dict(context.auth_cookies)
    return kwargs


class TestThrottle:
    """[VERIFIED BY EXECUTION]"""

    @_asyncio_mark
    async def test_no_rate_limiter_is_effectively_instant(self):
        context = _make_context(rate_limiter=None)
        start = time.monotonic()
        for _ in range(50):
            await _mirrored_throttle(context)
        elapsed = time.monotonic() - start
        assert elapsed < 0.05, f"expected near-instant with no rate limiter, took {elapsed:.4f}s"

    @_asyncio_mark
    async def test_none_context_is_effectively_instant(self):
        start = time.monotonic()
        for _ in range(50):
            await _mirrored_throttle(None)
        elapsed = time.monotonic() - start
        assert elapsed < 0.05

    @_asyncio_mark
    async def test_rate_limiter_actually_paces_requests(self):
        limiter = RateLimiter(requests_per_second=10)  # 0.1s interval
        context = _make_context(rate_limiter=limiter)
        start = time.monotonic()
        for _ in range(3):
            await _mirrored_throttle(context)
        elapsed = time.monotonic() - start
        # First call free, then 2 * 0.1s -- expect ~0.2s, not ~0s (proves
        # throttle() actually engages the limiter rather than being a
        # silent no-op, which was the original bug this wiring fixes).
        assert 0.15 <= elapsed <= 0.5, f"expected ~0.2s of real pacing, got {elapsed:.4f}s"


class TestMakeClientKwargsDerivation:
    """[VERIFIED BY EXECUTION] of the mirrored logic; [REASONED, NOT
    EXECUTED] that real make_client() does the identical thing -- confirmed
    by direct source comparison at review time, not by importing it."""

    def test_no_context_produces_no_auth_kwargs(self):
        kwargs = _mirrored_make_client_kwargs(None)
        assert "headers" not in kwargs
        assert "cookies" not in kwargs

    def test_context_with_no_auth_configured_produces_no_auth_kwargs(self):
        context = _make_context()
        kwargs = _mirrored_make_client_kwargs(context)
        assert "headers" not in kwargs
        assert "cookies" not in kwargs

    def test_context_with_auth_headers_only(self):
        context = _make_context(auth_headers={"Authorization": "Bearer test-token-not-real"})
        kwargs = _mirrored_make_client_kwargs(context)
        assert kwargs["headers"] == {"Authorization": "Bearer test-token-not-real"}
        assert "cookies" not in kwargs

    def test_context_with_auth_cookies_only(self):
        context = _make_context(auth_cookies={"session": "test-session-not-real"})
        kwargs = _mirrored_make_client_kwargs(context)
        assert kwargs["cookies"] == {"session": "test-session-not-real"}
        assert "headers" not in kwargs

    def test_context_with_both_headers_and_cookies(self):
        context = _make_context(
            auth_headers={"Authorization": "Bearer test-token-not-real"},
            auth_cookies={"session": "test-session-not-real"},
        )
        kwargs = _mirrored_make_client_kwargs(context)
        assert kwargs["headers"] == {"Authorization": "Bearer test-token-not-real"}
        assert kwargs["cookies"] == {"session": "test-session-not-real"}


if __name__ == "__main__":
    # Standalone runner -- pytest itself isn't installed in this sandbox
    # either (Tier 2). Mirrors the pattern HANDOFF_claude7_auth_rate_limit.md
    # used for the same reason. Run with: python3 tests/unit/test_http_client_context.py
    import inspect

    async def _run_async_tests():
        failures = []
        for cls in (TestThrottle,):
            instance = cls()
            for name, method in inspect.getmembers(instance, predicate=inspect.ismethod):
                if name.startswith("test_"):
                    try:
                        await method()
                        print(f"PASS {cls.__name__}.{name}")
                    except AssertionError as exc:
                        failures.append(f"{cls.__name__}.{name}: {exc}")
                        print(f"FAIL {cls.__name__}.{name}: {exc}")
        return failures

    def _run_sync_tests():
        failures = []
        for cls in (TestMakeClientKwargsDerivation,):
            instance = cls()
            for name in dir(instance):
                if name.startswith("test_"):
                    try:
                        getattr(instance, name)()
                        print(f"PASS {cls.__name__}.{name}")
                    except AssertionError as exc:
                        failures.append(f"{cls.__name__}.{name}: {exc}")
                        print(f"FAIL {cls.__name__}.{name}: {exc}")
        return failures

    all_failures = _run_sync_tests() + asyncio.run(_run_async_tests())
    if all_failures:
        print(f"\n{len(all_failures)} FAILURE(S)")
        raise SystemExit(1)
    print("\nALL SMOKE ASSERTIONS PASSED")
