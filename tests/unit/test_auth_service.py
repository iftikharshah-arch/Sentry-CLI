"""
Tests for app/services/auth_service.py's AuthService.

This used to test a hand-mirrored reimplementation (fake repos, a fake
verify_password) rather than the real class -- meaning the actual
password verification and actual token issuance had never been
exercised by a unit test, only indirectly through integration tests'
login flow. Real Postgres infra is available now, so this uses the
genuine AuthService, UserRepository, and RefreshTokenRepository
against a real DB session instead.
"""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthenticationError
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.refresh_token_repository import RefreshTokenRepository, hash_token
from app.repositories.user_repository import UserRepository
from app.security.passwords import hash_password
from app.services.auth_service import AuthService


@pytest.fixture
def auth_service(db_session: AsyncSession) -> AuthService:
    return AuthService(
        user_repo=UserRepository(db_session), refresh_token_repo=RefreshTokenRepository(db_session)
    )


@pytest.fixture
async def user_with_password(db_session: AsyncSession) -> User:
    user = User(
        username="realtest", email="realtest@example.com",
        password_hash=hash_password("correct-horse-battery-staple"), role="admin",
    )
    db_session.add(user)
    await db_session.flush()
    return user


class TestAuthenticate:
    @pytest.mark.asyncio
    async def test_correct_credentials_returns_token_pair_and_marks_login(
        self, auth_service: AuthService, user_with_password: User, db_session: AsyncSession
    ):
        assert user_with_password.last_login_at is None

        result = await auth_service.authenticate("realtest", "correct-horse-battery-staple")

        assert result.access_token
        assert result.refresh_token
        assert result.expires_in > 0
        await db_session.refresh(user_with_password)
        assert user_with_password.last_login_at is not None

    @pytest.mark.asyncio
    async def test_unknown_username_raises_authentication_error(self, auth_service: AuthService):
        with pytest.raises(AuthenticationError):
            await auth_service.authenticate("nobody", "whatever")

    @pytest.mark.asyncio
    async def test_wrong_password_raises_authentication_error(
        self, auth_service: AuthService, user_with_password: User
    ):
        with pytest.raises(AuthenticationError):
            await auth_service.authenticate("realtest", "wrong-password")

    @pytest.mark.asyncio
    async def test_unknown_user_and_wrong_password_raise_identical_error(
        self, auth_service: AuthService, user_with_password: User
    ):
        """
        Security property: must not be possible to distinguish "no
        such user" from "wrong password" by error message, or an
        attacker could enumerate valid usernames.
        """
        msg_unknown_user = msg_wrong_password = None
        try:
            await auth_service.authenticate("nobody", "whatever")
        except AuthenticationError as e:
            msg_unknown_user = str(e)
        try:
            await auth_service.authenticate("realtest", "wrong-password")
        except AuthenticationError as e:
            msg_wrong_password = str(e)

        assert msg_unknown_user == msg_wrong_password

    @pytest.mark.asyncio
    async def test_unknown_username_takes_comparable_time_to_wrong_password(
        self, auth_service: AuthService, user_with_password: User
    ):
        """
        KI-002 regression test. The error MESSAGE was already identical
        for both cases (see the test above) -- the bug was that the
        short-circuit `user is None or not verify_password(...)` meant
        verify_password (a deliberately slow Argon2 comparison) only
        ran when a user actually existed, so an unknown username
        returned near-instantly while a real username with a wrong
        password took measurably longer. That's a timing side-channel
        independent of the response body. A generous 3x tolerance is
        used to avoid sandbox-jitter flakiness while still easily
        catching the original bug, where skipping Argon2 entirely made
        the unknown-user path one to two orders of magnitude faster.
        """
        import time

        iterations = 5

        start = time.perf_counter()
        for _ in range(iterations):
            with pytest.raises(AuthenticationError):
                await auth_service.authenticate("nobody-at-all", "whatever")
        unknown_user_elapsed = time.perf_counter() - start

        start = time.perf_counter()
        for _ in range(iterations):
            with pytest.raises(AuthenticationError):
                await auth_service.authenticate("realtest", "wrong-password")
        wrong_password_elapsed = time.perf_counter() - start

        ratio = max(unknown_user_elapsed, wrong_password_elapsed) / min(
            unknown_user_elapsed, wrong_password_elapsed
        )
        assert ratio < 3.0, (
            f"unknown-username path ({unknown_user_elapsed:.4f}s) and wrong-password path "
            f"({wrong_password_elapsed:.4f}s) differ by {ratio:.1f}x -- timing side-channel regression"
        )

    @pytest.mark.asyncio
    async def test_issued_refresh_token_is_stored_hashed_not_raw(
        self, auth_service: AuthService, user_with_password: User, db_session: AsyncSession
    ):
        result = await auth_service.authenticate("realtest", "correct-horse-battery-staple")

        stored = await RefreshTokenRepository(db_session).get_valid_by_raw_token(result.refresh_token)
        assert stored is not None
        assert stored.token_hash == hash_token(result.refresh_token)
        assert stored.token_hash != result.refresh_token


class TestRefresh:
    @pytest.mark.asyncio
    async def test_valid_token_rotates_and_returns_new_pair(
        self, auth_service: AuthService, user_with_password: User, db_session: AsyncSession
    ):
        raw_token = "test-raw-refresh-token-value"
        old_token = RefreshToken(
            user_id=user_with_password.id, token_hash=hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), revoked=False,
        )
        db_session.add(old_token)
        await db_session.flush()

        result = await auth_service.refresh(raw_token)

        await db_session.refresh(old_token)
        assert old_token.revoked is True
        assert result.access_token
        assert result.refresh_token != raw_token

    @pytest.mark.asyncio
    async def test_invalid_token_raises_authentication_error(self, auth_service: AuthService):
        with pytest.raises(AuthenticationError):
            await auth_service.refresh("garbage-token-that-does-not-exist")

    @pytest.mark.asyncio
    async def test_expired_token_raises_authentication_error(
        self, auth_service: AuthService, user_with_password: User, db_session: AsyncSession
    ):
        raw_token = "expired-token-value"
        expired = RefreshToken(
            user_id=user_with_password.id, token_hash=hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) - timedelta(days=1), revoked=False,
        )
        db_session.add(expired)
        await db_session.flush()

        with pytest.raises(AuthenticationError):
            await auth_service.refresh(raw_token)

    @pytest.mark.asyncio
    async def test_already_revoked_token_raises_authentication_error(
        self, auth_service: AuthService, user_with_password: User, db_session: AsyncSession
    ):
        """Reuse of an already-rotated token must be rejected (ADR-0004)."""
        raw_token = "already-revoked-token"
        revoked = RefreshToken(
            user_id=user_with_password.id, token_hash=hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), revoked=True,
        )
        db_session.add(revoked)
        await db_session.flush()

        with pytest.raises(AuthenticationError):
            await auth_service.refresh(raw_token)

    @pytest.mark.asyncio
    async def test_revoked_token_reuse_triggers_revoke_all_for_user(
        self, auth_service: AuthService, user_with_password: User, db_session: AsyncSession
    ):
        """
        KI-003: presenting an already-revoked (rotated-past) token again
        is a likely-compromise signal -- someone has a stale copy of a
        token the legitimate user already rotated past. Must revoke
        every active session for that user, not just reject this one.
        """
        raw_token = "stolen-and-replayed-token"
        already_revoked = RefreshToken(
            user_id=user_with_password.id, token_hash=hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), revoked=True,
        )
        other_active_session = RefreshToken(
            user_id=user_with_password.id, token_hash=hash_token("some-other-legit-session"),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), revoked=False,
        )
        db_session.add_all([already_revoked, other_active_session])
        await db_session.flush()

        with pytest.raises(AuthenticationError):
            await auth_service.refresh(raw_token)

        await db_session.refresh(other_active_session)
        assert other_active_session.revoked is True, (
            "a revoked-token replay must revoke every session for that user, "
            "including ones unrelated to the replayed token itself"
        )

    @pytest.mark.asyncio
    async def test_expired_but_not_revoked_token_does_not_trigger_revoke_all(
        self, auth_service: AuthService, user_with_password: User, db_session: AsyncSession
    ):
        """
        An expired-but-never-revoked token is just a stale session (e.g.
        an old browser tab), not a compromise signal -- must NOT trigger
        the same mass-revocation response as KI-003's actual target case.
        """
        raw_token = "merely-expired-token"
        expired = RefreshToken(
            user_id=user_with_password.id, token_hash=hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) - timedelta(days=1), revoked=False,
        )
        other_active_session = RefreshToken(
            user_id=user_with_password.id, token_hash=hash_token("some-other-legit-session-2"),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), revoked=False,
        )
        db_session.add_all([expired, other_active_session])
        await db_session.flush()

        with pytest.raises(AuthenticationError):
            await auth_service.refresh(raw_token)

        await db_session.refresh(other_active_session)
        assert other_active_session.revoked is False


class TestLogout:
    @pytest.mark.asyncio
    async def test_valid_token_gets_revoked(
        self, auth_service: AuthService, user_with_password: User, db_session: AsyncSession
    ):
        raw_token = "logout-test-token"
        token = RefreshToken(
            user_id=user_with_password.id, token_hash=hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), revoked=False,
        )
        db_session.add(token)
        await db_session.flush()

        await auth_service.logout(raw_token)

        await db_session.refresh(token)
        assert token.revoked is True

    @pytest.mark.asyncio
    async def test_already_invalid_token_does_not_raise(self, auth_service: AuthService):
        """Logout is idempotent -- an already-invalid token is a silent no-op, not an error."""
        await auth_service.logout("this-token-does-not-exist")  # should not raise


class TestRevokeAllForUser:
    @pytest.mark.asyncio
    async def test_revokes_only_active_tokens_for_that_user(
        self, db_session: AsyncSession, user_with_password: User, admin_user
    ):
        """Not wired to any route yet (no such endpoint in the API
        contract), but still real, callable repository code worth
        testing directly."""
        from app.repositories.refresh_token_repository import RefreshTokenRepository

        repo = RefreshTokenRepository(db_session)
        active = RefreshToken(
            user_id=user_with_password.id, token_hash=hash_token("active-1"),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), revoked=False,
        )
        already_revoked = RefreshToken(
            user_id=user_with_password.id, token_hash=hash_token("already-revoked-1"),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), revoked=True,
        )
        other_users_token = RefreshToken(
            user_id=admin_user.id, token_hash=hash_token("other-user-1"),
            expires_at=datetime.now(timezone.utc) + timedelta(days=7), revoked=False,
        )
        db_session.add_all([active, already_revoked, other_users_token])
        await db_session.flush()

        await repo.revoke_all_for_user(user_with_password.id)

        await db_session.refresh(active)
        await db_session.refresh(other_users_token)
        assert active.revoked is True
        assert other_users_token.revoked is False  # untouched -- belongs to a different user
