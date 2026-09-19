"""
Rate limiting.

ThreatModel.md section 3 (Denial of Service) requires rate limiting on
`POST /api/v1/auth/login` (brute-force) and `POST /api/v1/scans`
(resource exhaustion). ARCHITECTURE.md section 6 confirms Phase 1 has
no separate worker/queue/cache service (no Redis) -- so this is a
simple in-process sliding-window limiter, keyed by client IP for the
unauthenticated login route and by user id for the authenticated scan
route. Explicitly NOT distributed-safe; fine for a single-process
Phase-1 deployment (ARCHITECTURE.md section 6), would need a shared
store (Redis) if the app is ever scaled to multiple processes -- flag
that as a follow-up if/when that happens, don't silently assume it
still works.
"""

import time
from collections import defaultdict

from fastapi import HTTPException, Request, status

from app.config.settings import get_settings


class _SlidingWindowLimiter:
    _MAX_KEYS = 10_000

    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = defaultdict(list)

    def check(self, key: str, *, limit: int, window_seconds: int) -> None:
        now = time.monotonic()
        window_start = now - window_seconds

        # Bound attacker-controlled key growth. Sweep empty/expired keys
        # before admitting a new one; fail closed if the cap is still hit.
        if key not in self._hits and len(self._hits) >= self._MAX_KEYS:
            for existing_key, existing_hits in list(self._hits.items()):
                if not existing_hits or existing_hits[-1] < window_start:
                    self._hits.pop(existing_key, None)
            if len(self._hits) >= self._MAX_KEYS:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many requests. Please try again later.",
                )

        hits = self._hits[key]
        # Drop expired hits.
        while hits and hits[0] < window_start:
            hits.pop(0)

        if len(hits) >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Please try again later.",
            )

        hits.append(now)

    def reset(self) -> None:
        """
        Clears all tracked hits. These limiters are in-process
        singletons (module docstring) with no distributed store behind
        them -- correct for a single-process deployment, but that same
        singleton-ness means state silently persists across test
        functions within one pytest process unless something explicitly
        clears it. Without this, a test suite that logs in (or hits any
        route sharing a limiter) enough times trips 429s in *later*,
        unrelated tests, non-deterministically depending on run
        order/count. See tests/conftest.py's autouse
        `_reset_rate_limiters` fixture, which calls `reset_all_rate_limiters()`
        before every test for exactly this reason.
        """
        self._hits.clear()


_login_limiter = _SlidingWindowLimiter()
_login_username_limiter = _SlidingWindowLimiter()
_scan_creation_limiter = _SlidingWindowLimiter()
_change_password_limiter = _SlidingWindowLimiter()
_refresh_limiter = _SlidingWindowLimiter()
_ai_question_limiter = _SlidingWindowLimiter()


def reset_all_rate_limiters() -> None:
    """Test-only helper -- see `_SlidingWindowLimiter.reset`'s docstring. Not called anywhere in production request handling."""
    _login_limiter.reset()
    _login_username_limiter.reset()
    _scan_creation_limiter.reset()
    _change_password_limiter.reset()
    _refresh_limiter.reset()
    _ai_question_limiter.reset()


def rate_limit_login(request: Request) -> None:
    settings = get_settings()
    client_ip = request.client.host if request.client else "unknown"
    _login_limiter.check(
        key=client_ip,
        limit=settings.LOGIN_RATE_LIMIT_ATTEMPTS,
        window_seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS,
    )


def rate_limit_login_username(username: str) -> None:
    """
    SECURITY-AUDIT (Claude D, SEC-004 -- in-process half only).

    Independent second tier alongside rate_limit_login: that one is
    IP-keyed and doesn't slow a distributed attacker (many source
    IPs) making a handful of guesses each against one known username.
    This is keyed by the submitted username itself instead, with a
    longer window -- deliberately a *separate* dependency/call, not a
    replacement, so either limiter alone can 429 a request.

    Not called as a FastAPI route dependency (unlike rate_limit_login)
    because the username lives in the request body, not something a
    dependency can see before the body is parsed -- call this
    explicitly from within the login route handler instead, same
    pattern as rate_limit_change_password.

    Deliberately keys on the raw submitted username, not a normalized/
    validated one and not "does this user exist" -- an attacker
    enumerating usernames should be throttled by the attempt itself,
    not only after a real account is confirmed to exist (which would
    reintroduce a KI-002-style signal: real usernames getting
    throttled while fake ones don't).
    """
    settings = get_settings()
    _login_username_limiter.check(
        key=username.strip().casefold(),
        limit=settings.LOGIN_USERNAME_RATE_LIMIT_ATTEMPTS,
        window_seconds=settings.LOGIN_USERNAME_RATE_LIMIT_WINDOW_SECONDS,
    )


def rate_limit_refresh(request: Request) -> None:
    """
    SECURITY-AUDIT (Claude D, SEC-002): POST /auth/refresh previously
    had no rate limit at all -- inconsistent with login and
    change-password, both of which are throttled. IP-keyed like
    login (refresh tokens themselves are unguessable in practice, so
    this is a DoS/consistency control, not a brute-force-critical
    one) and deliberately more lenient (see REFRESH_RATE_LIMIT_*'s
    own docstring in config/settings.py) since a legitimate SPA calls
    this routinely via a 401-retry-refresh interceptor.
    """
    settings = get_settings()
    client_ip = request.client.host if request.client else "unknown"
    _refresh_limiter.check(
        key=client_ip,
        limit=settings.REFRESH_RATE_LIMIT_ATTEMPTS,
        window_seconds=settings.REFRESH_RATE_LIMIT_WINDOW_SECONDS,
    )


def rate_limit_scan_creation(user_id: str) -> None:
    settings = get_settings()
    _scan_creation_limiter.check(
        key=user_id,
        limit=settings.SCAN_CREATION_RATE_LIMIT_ATTEMPTS,
        window_seconds=settings.SCAN_CREATION_RATE_LIMIT_WINDOW_SECONDS,
    )


def rate_limit_ai_question(user_id: str) -> None:
    """
    Keyed by user id, same reasoning as rate_limit_change_password
    below: POST /ai/ask requires a valid access token, so IP-keying
    would be both wrong (shared IP/NAT) and weaker. See
    Settings.AI_QUESTION_RATE_LIMIT_* for why this has its own,
    separate budget from scan creation -- free-form questions are
    uncached (service.py's `ask_question`), unlike the five fixed
    report-generation tasks.
    """
    settings = get_settings()
    _ai_question_limiter.check(
        key=user_id,
        limit=settings.AI_QUESTION_RATE_LIMIT_ATTEMPTS,
        window_seconds=settings.AI_QUESTION_RATE_LIMIT_WINDOW_SECONDS,
    )


def rate_limit_change_password(user_id: str) -> None:
    """
    SECURITY-AUDIT (Claude D, SEC-001): previously imported and called
    by app/api/v1/auth.py::change_password but never defined anywhere
    in this module -- an ImportError at process startup, since
    app.main imports auth_router at module load time. Restored here
    following the exact same keyed-sliding-window pattern as
    rate_limit_login/rate_limit_scan_creation.

    Keyed by user id (not client IP): this route requires a valid
    access token, so the caller is already an authenticated account;
    the threat this guards against is a stolen/hijacked session
    brute-forcing `current_password` (AuthService.change_password
    requires the current password even when must_change_password is
    set), not an anonymous client -- IP-keying would be both wrong
    (multiple legitimate users can share an IP/NAT) and weaker
    (irrelevant if the attacker already holds a valid access token).
    """
    settings = get_settings()
    _change_password_limiter.check(
        key=user_id,
        limit=settings.CHANGE_PASSWORD_RATE_LIMIT_ATTEMPTS,
        window_seconds=settings.CHANGE_PASSWORD_RATE_LIMIT_WINDOW_SECONDS,
    )
