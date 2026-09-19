"""
Integration tests for API_CONTRACTS.md §1 (auth flow).

Requires a reachable Postgres test database (see tests/conftest.py).
Exercises the real routes end-to-end against the models/migration
defined this sprint, not mocks -- this is the piece that proves the
schema, repositories, service, and routes actually fit together.
"""

import pytest
from httpx import AsyncClient

from app.models.user import User


class TestLogin:
    @pytest.mark.asyncio
    async def test_login_with_correct_credentials_returns_access_token(
        self, client: AsyncClient, admin_user: User
    ):
        response = await client.post(
            "/api/v1/auth/login",
            json={"username": "testadmin", "password": "correct-horse-battery-staple"},
        )

        assert response.status_code == 200
        body = response.json()
        assert body["token_type"] == "bearer"
        assert body["expires_in"] == 900
        assert "access_token" in body
        assert "refresh_token" in response.cookies

    @pytest.mark.asyncio
    async def test_login_with_wrong_password_returns_401(
        self, client: AsyncClient, admin_user: User
    ):
        response = await client.post(
            "/api/v1/auth/login", json={"username": "testadmin", "password": "wrong-password"}
        )
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "AUTHENTICATION_ERROR"

    @pytest.mark.asyncio
    async def test_login_with_unknown_username_returns_401(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/auth/login", json={"username": "nobody", "password": "whatever"}
        )
        assert response.status_code == 401


class TestMe:
    @pytest.mark.asyncio
    async def test_me_requires_authentication(self, client: AsyncClient):
        response = await client.get("/api/v1/auth/me")
        assert response.status_code in (401, 403)  # HTTPBearer with auto_error raises 403 pre-auth

    @pytest.mark.asyncio
    async def test_me_returns_current_user(self, client: AsyncClient, admin_user: User):
        login_response = await client.post(
            "/api/v1/auth/login",
            json={"username": "testadmin", "password": "correct-horse-battery-staple"},
        )
        access_token = login_response.json()["access_token"]

        response = await client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {access_token}"}
        )

        assert response.status_code == 200
        body = response.json()
        assert body["username"] == "testadmin"
        assert body["role"] == "super_admin"  # admin_user fixture's role, post-0005_iam_rbac_and_audit (0005 maps legacy 'admin' rows to 'super_admin')


class TestRefreshAndLogout:
    @pytest.mark.asyncio
    async def test_refresh_without_cookie_returns_401(self, client: AsyncClient):
        response = await client.post("/api/v1/auth/refresh")
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_refresh_rotates_token_and_old_one_stops_working(
        self, client: AsyncClient, admin_user: User
    ):
        login_response = await client.post(
            "/api/v1/auth/login",
            json={"username": "testadmin", "password": "correct-horse-battery-staple"},
        )
        old_refresh_cookie = login_response.cookies.get("refresh_token")

        client.cookies.set("refresh_token", old_refresh_cookie)
        refresh_response = await client.post("/api/v1/auth/refresh")
        assert refresh_response.status_code == 200

        new_refresh_cookie = refresh_response.cookies.get("refresh_token")
        assert new_refresh_cookie != old_refresh_cookie

        # Old refresh token must now be rejected (rotation, per ADR-0004).
        client.cookies.set("refresh_token", old_refresh_cookie)
        second_attempt = await client.post("/api/v1/auth/refresh")
        assert second_attempt.status_code == 401

    @pytest.mark.asyncio
    async def test_logout_revokes_refresh_token(self, client: AsyncClient, admin_user: User):
        login_response = await client.post(
            "/api/v1/auth/login",
            json={"username": "testadmin", "password": "correct-horse-battery-staple"},
        )
        refresh_cookie = login_response.cookies.get("refresh_token")
        client.cookies.set("refresh_token", refresh_cookie)

        logout_response = await client.post("/api/v1/auth/logout")
        assert logout_response.status_code == 204

        client.cookies.set("refresh_token", refresh_cookie)
        reuse_attempt = await client.post("/api/v1/auth/refresh")
        assert reuse_attempt.status_code == 401


class TestRegister:
    @pytest.mark.asyncio
    async def test_register_creates_standard_user(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "newuser",
                "email": "newuser@example.com",
                "password": "Str0ng!Passw0rd",
                "confirm_password": "Str0ng!Passw0rd",
            },
        )
        assert response.status_code == 201
        body = response.json()
        assert body["username"] == "newuser"
        # Feature spec section 1: public registration ALWAYS creates a
        # standard user -- there is no field on the request that could
        # have asked for anything else.
        assert body["role"] == "standard_user"

    @pytest.mark.asyncio
    async def test_register_then_login_works(self, client: AsyncClient):
        await client.post(
            "/api/v1/auth/register",
            json={
                "username": "loginafterreg",
                "email": "loginafterreg@example.com",
                "password": "Str0ng!Passw0rd",
                "confirm_password": "Str0ng!Passw0rd",
            },
        )
        response = await client.post(
            "/api/v1/auth/login", json={"username": "loginafterreg", "password": "Str0ng!Passw0rd"}
        )
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_duplicate_username_returns_409(self, client: AsyncClient, admin_user: User):
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "testadmin",  # matches admin_user fixture
                "email": "different@example.com",
                "password": "Str0ng!Passw0rd",
                "confirm_password": "Str0ng!Passw0rd",
            },
        )
        assert response.status_code == 409

    @pytest.mark.asyncio
    async def test_duplicate_email_returns_409(self, client: AsyncClient, admin_user: User):
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "differentusername",
                "email": "testadmin@example.com",  # matches admin_user fixture
                "password": "Str0ng!Passw0rd",
                "confirm_password": "Str0ng!Passw0rd",
            },
        )
        assert response.status_code == 409

    @pytest.mark.asyncio
    async def test_weak_password_returns_422(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/auth/register",
            json={"username": "weakpw", "email": "weakpw@example.com", "password": "weak", "confirm_password": "weak"},
        )
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "WEAK_PASSWORD"

    @pytest.mark.asyncio
    async def test_mismatched_confirm_password_returns_422(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "mismatch",
                "email": "mismatch@example.com",
                "password": "Str0ng!Passw0rd",
                "confirm_password": "Different1!",
            },
        )
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_registration_disabled_returns_403(self, client: AsyncClient, test_settings):
        test_settings.REGISTRATION_ENABLED = False
        try:
            response = await client.post(
                "/api/v1/auth/register",
                json={
                    "username": "shouldnotwork",
                    "email": "shouldnotwork@example.com",
                    "password": "Str0ng!Passw0rd",
                    "confirm_password": "Str0ng!Passw0rd",
                },
            )
            assert response.status_code == 403
        finally:
            test_settings.REGISTRATION_ENABLED = True


class TestAccountLockout:
    @pytest.mark.asyncio
    async def test_repeated_failures_lock_the_account(
        self, client: AsyncClient, admin_user: User, test_settings, monkeypatch
    ):
        # LOGIN_RATE_LIMIT_ATTEMPTS and ACCOUNT_LOCKOUT_THRESHOLD both
        # default to 5 -- two independent defenses (per-IP vs per-account)
        # that happen to share a number. In production either one
        # kicking in is a correct outcome, but to test account lockout
        # *specifically* (not "whichever limit is hit first"), raise the
        # IP-level limit out of the way for this test only.
        #
        # Note this can't be done via the usual `test_settings` DI
        # override: app/core/rate_limit.py's functions call the module-level
        # `get_settings()` (an `@lru_cache` singleton) directly rather than
        # receiving Settings through FastAPI's Depends -- so
        # `app.dependency_overrides[get_settings]` (which IS how every
        # route-level `Settings = Depends(get_settings)` gets `test_settings`)
        # never reaches this particular code path. Monkeypatching the name
        # `app.core.rate_limit.get_settings` directly is what actually
        # affects it.
        test_settings.LOGIN_RATE_LIMIT_ATTEMPTS = test_settings.ACCOUNT_LOCKOUT_THRESHOLD + 10
        monkeypatch.setattr("app.core.rate_limit.get_settings", lambda: test_settings)

        for _ in range(test_settings.ACCOUNT_LOCKOUT_THRESHOLD):
            response = await client.post(
                "/api/v1/auth/login", json={"username": "testadmin", "password": "wrong-password"}
            )
            assert response.status_code == 401

        # Even the CORRECT password is now rejected -- the account itself is locked,
        # not just this one bad guess.
        response = await client.post(
            "/api/v1/auth/login",
            json={"username": "testadmin", "password": "correct-horse-battery-staple"},
        )
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "ACCOUNT_LOCKED"


class TestChangePasswordExtended:
    @pytest.mark.asyncio
    async def test_reusing_current_password_is_rejected(self, client: AsyncClient, auth_headers: dict[str, str]):
        response = await client.post(
            "/api/v1/auth/change-password",
            headers=auth_headers,
            json={"current_password": "correct-horse-battery-staple", "new_password": "correct-horse-battery-staple"},
        )
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "PASSWORD_REUSE"

    @pytest.mark.asyncio
    async def test_wrong_current_password_is_rejected(self, client: AsyncClient, auth_headers: dict[str, str]):
        response = await client.post(
            "/api/v1/auth/change-password",
            headers=auth_headers,
            json={"current_password": "not-the-real-password", "new_password": "NewPassw0rd!23"},
        )
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_successful_change_revokes_other_sessions(self, client: AsyncClient, admin_user: User):
        login_response = await client.post(
            "/api/v1/auth/login",
            json={"username": "testadmin", "password": "correct-horse-battery-staple"},
        )
        access_token = login_response.json()["access_token"]
        refresh_cookie = login_response.cookies.get("refresh_token")

        change_response = await client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {access_token}"},
            json={"current_password": "correct-horse-battery-staple", "new_password": "NewPassw0rd!23"},
        )
        assert change_response.status_code == 204

        client.cookies.set("refresh_token", refresh_cookie)
        refresh_response = await client.post("/api/v1/auth/refresh")
        assert refresh_response.status_code == 401


class TestForgotAndResetPassword:
    @pytest.mark.asyncio
    async def test_forgot_password_always_returns_200(self, client: AsyncClient, admin_user: User):
        known = await client.post("/api/v1/auth/forgot-password", json={"identifier": "testadmin"})
        unknown = await client.post("/api/v1/auth/forgot-password", json={"identifier": "nobody-at-all"})
        assert known.status_code == 200
        assert unknown.status_code == 200
        # Same shape either way -- no enumeration signal in the response body.
        assert known.json() == unknown.json()

    @pytest.mark.asyncio
    async def test_reset_with_invalid_token_returns_401(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/auth/reset-password",
            json={"token": "not-a-real-token", "new_password": "NewPassw0rd!23", "confirm_password": "NewPassw0rd!23"},
        )
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_reset_with_valid_token_then_login_with_new_password(
        self, client: AsyncClient, admin_user: User, db_session
    ):
        from app.repositories.account_token_repository import AccountTokenRepository
        from app.models.account_token import AccountTokenPurpose

        repo = AccountTokenRepository(db_session)
        _row, raw_token = await repo.create(
            user_id=admin_user.id, purpose=AccountTokenPurpose.PASSWORD_RESET, ttl_minutes=30
        )
        await db_session.commit()

        reset_response = await client.post(
            "/api/v1/auth/reset-password",
            json={"token": raw_token, "new_password": "NewPassw0rd!23", "confirm_password": "NewPassw0rd!23"},
        )
        assert reset_response.status_code == 204

        login_response = await client.post(
            "/api/v1/auth/login", json={"username": "testadmin", "password": "NewPassw0rd!23"}
        )
        assert login_response.status_code == 200

    @pytest.mark.asyncio
    async def test_reset_token_is_single_use(self, client: AsyncClient, admin_user: User, db_session):
        from app.repositories.account_token_repository import AccountTokenRepository
        from app.models.account_token import AccountTokenPurpose

        repo = AccountTokenRepository(db_session)
        _row, raw_token = await repo.create(
            user_id=admin_user.id, purpose=AccountTokenPurpose.PASSWORD_RESET, ttl_minutes=30
        )
        await db_session.commit()

        first = await client.post(
            "/api/v1/auth/reset-password",
            json={"token": raw_token, "new_password": "NewPassw0rd!23", "confirm_password": "NewPassw0rd!23"},
        )
        assert first.status_code == 204

        second = await client.post(
            "/api/v1/auth/reset-password",
            json={"token": raw_token, "new_password": "AnotherOne!456", "confirm_password": "AnotherOne!456"},
        )
        assert second.status_code == 401


class TestSessions:
    @pytest.mark.asyncio
    async def test_list_sessions_flags_the_current_one(self, client: AsyncClient, admin_user: User):
        login_response = await client.post(
            "/api/v1/auth/login",
            json={"username": "testadmin", "password": "correct-horse-battery-staple"},
        )
        access_token = login_response.json()["access_token"]
        refresh_cookie = login_response.cookies.get("refresh_token")
        client.cookies.set("refresh_token", refresh_cookie)

        response = await client.get("/api/v1/auth/sessions", headers={"Authorization": f"Bearer {access_token}"})
        assert response.status_code == 200
        sessions = response.json()
        assert len(sessions) == 1
        assert sessions[0]["is_current"] is True

    @pytest.mark.asyncio
    async def test_logout_all_sessions_clears_the_list(self, client: AsyncClient, admin_user: User):
        login_response = await client.post(
            "/api/v1/auth/login",
            json={"username": "testadmin", "password": "correct-horse-battery-staple"},
        )
        access_token = login_response.json()["access_token"]

        logout_all = await client.post(
            "/api/v1/auth/sessions/logout-all", headers={"Authorization": f"Bearer {access_token}"}
        )
        assert logout_all.status_code == 204

        listing = await client.get("/api/v1/auth/sessions", headers={"Authorization": f"Bearer {access_token}"})
        assert listing.status_code == 200
        assert listing.json() == []


class TestProfile:
    @pytest.mark.asyncio
    async def test_update_full_name(self, client: AsyncClient, auth_headers: dict[str, str]):
        response = await client.patch(
            "/api/v1/auth/profile", headers=auth_headers, json={"full_name": "Test Admin"}
        )
        assert response.status_code == 200
        assert response.json()["full_name"] == "Test Admin"

    @pytest.mark.asyncio
    async def test_email_change_is_pending_until_verified(self, client: AsyncClient, auth_headers: dict[str, str]):
        response = await client.patch(
            "/api/v1/auth/profile", headers=auth_headers, json={"email": "new-address@example.com"}
        )
        assert response.status_code == 200
        body = response.json()
        assert body["email"] == "testadmin@example.com"  # unchanged
        assert body["pending_email"] == "new-address@example.com"

    @pytest.mark.asyncio
    async def test_verify_email_completes_the_change(
        self, client: AsyncClient, admin_user: User, auth_headers: dict[str, str], db_session
    ):
        patch_response = await client.patch(
            "/api/v1/auth/profile", headers=auth_headers, json={"email": "verified@example.com"}
        )
        assert patch_response.json()["pending_email"] == "verified@example.com"

        from app.repositories.account_token_repository import AccountTokenRepository
        from app.models.account_token import AccountTokenPurpose

        # request_email_change (triggered by the PATCH above) already
        # issued and emailed a real token -- we don't have that raw
        # value here (only its hash is ever stored), so issue a second
        # one directly via the repository to get a raw value to verify
        # with. This exercises the exact same consume-and-apply code
        # path POST /auth/verify-email calls in production.
        repo = AccountTokenRepository(db_session)
        _row, raw_token = await repo.create(
            user_id=admin_user.id,
            purpose=AccountTokenPurpose.EMAIL_VERIFICATION,
            ttl_minutes=60,
            metadata={"new_email": "verified@example.com"},
        )
        await db_session.commit()

        verify_response = await client.post("/api/v1/auth/verify-email", params={"token": raw_token})
        assert verify_response.status_code == 200
        body = verify_response.json()
        assert body["email"] == "verified@example.com"
        assert body["pending_email"] is None

    @pytest.mark.asyncio
    async def test_verify_email_with_invalid_token_returns_401(self, client: AsyncClient):
        response = await client.post("/api/v1/auth/verify-email", params={"token": "garbage"})
        assert response.status_code == 401
