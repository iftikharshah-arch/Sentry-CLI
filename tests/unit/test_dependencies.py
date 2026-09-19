"""
Tests for app/security/dependencies.py.

This used to have zero real coverage of require_role()/get_current_user
-- only a hand-mirrored reimplementation of require_role()'s inner
check, not the actual function. Real Postgres/DB session infra is
available now, so this calls the genuine functions directly instead.
get_current_subject is still covered only indirectly (via the many
integration tests exercising it through real authenticated requests)
since it needs FastAPI's HTTPBearer credentials object specifically.
"""

import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthenticationError, AuthorizationError
from app.security.dependencies import get_current_user_allow_password_change_pending, require_role


class TestGetCurrentUser:
    @pytest.mark.asyncio
    async def test_resolves_real_user(self, db_session: AsyncSession, admin_user):
        user = await get_current_user_allow_password_change_pending(subject=str(admin_user.id), session=db_session)
        assert user.id == admin_user.id
        assert user.username == admin_user.username

    @pytest.mark.asyncio
    async def test_deleted_or_unknown_user_raises_authentication_error(self, db_session: AsyncSession):
        with pytest.raises(AuthenticationError):
            await get_current_user_allow_password_change_pending(subject=str(uuid.uuid4()), session=db_session)


class TestRequireRole:
    @pytest.mark.asyncio
    async def test_matching_role_returns_user(self, db_session: AsyncSession, admin_user):
        dependency = require_role("super_admin")
        user = await get_current_user_allow_password_change_pending(subject=str(admin_user.id), session=db_session)

        result = dependency(user=user)
        assert result.id == admin_user.id

    def test_non_matching_role_raises_authorization_error(self, admin_user):
        dependency = require_role("superadmin")

        with pytest.raises(AuthorizationError):
            dependency(user=admin_user)

    def test_matches_against_multiple_allowed_roles(self, admin_user):
        dependency = require_role("editor", "super_admin")
        result = dependency(user=admin_user)
        assert result is admin_user

    def test_empty_allowed_roles_rejects_everyone(self, admin_user):
        dependency = require_role()

        with pytest.raises(AuthorizationError):
            dependency(user=admin_user)
