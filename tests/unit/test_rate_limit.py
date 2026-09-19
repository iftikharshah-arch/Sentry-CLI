import pytest
from fastapi import HTTPException

from app.core.rate_limit import (
    _SlidingWindowLimiter,
    rate_limit_change_password,
    rate_limit_login_username,
    rate_limit_refresh,
)


class TestRateLimitLoginUsername:
    """SEC-004 (in-process half): a second, username-keyed throttle
    independent of the existing IP-keyed rate_limit_login."""

    def test_allows_requests_under_limit(self, monkeypatch):
        from app.core import rate_limit as rate_limit_module

        monkeypatch.setattr(rate_limit_module, "_login_username_limiter", _SlidingWindowLimiter())
        for _ in range(10):
            rate_limit_login_username("alice")  # should not raise (default limit is 10)

    def test_blocks_requests_over_limit(self, monkeypatch):
        from app.core import rate_limit as rate_limit_module

        monkeypatch.setattr(rate_limit_module, "_login_username_limiter", _SlidingWindowLimiter())
        for _ in range(10):
            rate_limit_login_username("bob")

        with pytest.raises(HTTPException) as exc_info:
            rate_limit_login_username("bob")
        assert exc_info.value.status_code == 429

    def test_keyed_per_username_not_shared(self, monkeypatch):
        from app.core import rate_limit as rate_limit_module

        monkeypatch.setattr(rate_limit_module, "_login_username_limiter", _SlidingWindowLimiter())
        for _ in range(10):
            rate_limit_login_username("carol")

        rate_limit_login_username("dave")  # should not raise -- independent key


class TestRateLimitRefresh:
    """SEC-002: POST /auth/refresh previously had no rate limit at all."""

    class _FakeClient:
        def __init__(self, host: str) -> None:
            self.host = host

    class _FakeRequest:
        def __init__(self, host: str) -> None:
            self.client = TestRateLimitRefresh._FakeClient(host)

    def test_allows_requests_under_limit(self, monkeypatch):
        from app.core import rate_limit as rate_limit_module

        monkeypatch.setattr(rate_limit_module, "_refresh_limiter", _SlidingWindowLimiter())
        req = self._FakeRequest("1.2.3.4")
        for _ in range(20):
            rate_limit_refresh(req)  # should not raise (default limit is 20)

    def test_blocks_requests_over_limit(self, monkeypatch):
        from app.core import rate_limit as rate_limit_module

        monkeypatch.setattr(rate_limit_module, "_refresh_limiter", _SlidingWindowLimiter())
        req = self._FakeRequest("5.6.7.8")
        for _ in range(20):
            rate_limit_refresh(req)

        with pytest.raises(HTTPException) as exc_info:
            rate_limit_refresh(req)
        assert exc_info.value.status_code == 429


class TestRateLimitChangePassword:
    """
    Regression test for SEC-001 (docs/security/FINAL_SECURITY_REPORT.md):
    app/api/v1/auth.py imports and calls rate_limit_change_password, but
    the function did not exist in this module -- an ImportError at
    application startup. This test exists to fail loudly again if that
    ever regresses, since nothing else in the suite imported this name
    directly (it was only reachable via the auth router import chain).
    """

    def test_allows_requests_under_limit(self, monkeypatch):
        from app.core import rate_limit as rate_limit_module

        monkeypatch.setattr(rate_limit_module, "_change_password_limiter", _SlidingWindowLimiter())
        for _ in range(5):
            rate_limit_change_password("user-1")  # should not raise (default limit is 5)

    def test_blocks_requests_over_limit(self, monkeypatch):
        from app.core import rate_limit as rate_limit_module

        monkeypatch.setattr(rate_limit_module, "_change_password_limiter", _SlidingWindowLimiter())
        for _ in range(5):
            rate_limit_change_password("user-2")

        with pytest.raises(HTTPException) as exc_info:
            rate_limit_change_password("user-2")
        assert exc_info.value.status_code == 429

    def test_keyed_per_user_not_shared(self, monkeypatch):
        from app.core import rate_limit as rate_limit_module

        monkeypatch.setattr(rate_limit_module, "_change_password_limiter", _SlidingWindowLimiter())
        for _ in range(5):
            rate_limit_change_password("user-a")

        rate_limit_change_password("user-b")  # should not raise -- independent key


class TestSlidingWindowLimiter:
    def test_allows_requests_under_limit(self):
        limiter = _SlidingWindowLimiter()
        for _ in range(5):
            limiter.check("key", limit=5, window_seconds=60)  # should not raise

    def test_blocks_requests_over_limit(self):
        limiter = _SlidingWindowLimiter()
        for _ in range(5):
            limiter.check("key", limit=5, window_seconds=60)

        with pytest.raises(HTTPException) as exc_info:
            limiter.check("key", limit=5, window_seconds=60)
        assert exc_info.value.status_code == 429

    def test_different_keys_are_independent(self):
        limiter = _SlidingWindowLimiter()
        for _ in range(5):
            limiter.check("key-a", limit=5, window_seconds=60)

        limiter.check("key-b", limit=5, window_seconds=60)  # should not raise
