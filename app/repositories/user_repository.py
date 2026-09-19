"""User repository -- all `users` table access goes through here."""

from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import func, or_, select

from app.models.user import User
from app.repositories.base import BaseRepository


class UserRepository(BaseRepository[User]):
    model = User

    async def list_paginated(
        self,
        *,
        page: int,
        page_size: int,
        role_filter: str | None = None,
        is_active_filter: bool | None = None,
        search: str | None = None,
    ) -> tuple[list[User], int]:
        """
        Backs GET /api/v1/users (users.py's list_users). This method was
        never implemented despite the route calling it -- every request
        to the user management page raised AttributeError:
        'UserRepository' object has no attribute 'list_paginated',
        which FastAPI turns into an unhandled-exception response the
        browser reports as a network error rather than a readable API
        error. Filters/pagination follow the same shape as the other
        repositories' list_paginated (e.g. audit_log_repository.py).
        """
        query = select(User)
        count_query = select(func.count()).select_from(User)

        if role_filter is not None:
            query = query.where(User.role == role_filter)
            count_query = count_query.where(User.role == role_filter)
        if is_active_filter is not None:
            query = query.where(User.is_active.is_(is_active_filter))
            count_query = count_query.where(User.is_active.is_(is_active_filter))
        if search:
            pattern = f"%{search}%"
            search_clause = or_(User.username.ilike(pattern), User.email.ilike(pattern))
            query = query.where(search_clause)
            count_query = count_query.where(search_clause)

        query = query.order_by(User.created_at.desc()).offset((page - 1) * page_size).limit(page_size)

        total = (await self.session.execute(count_query)).scalar_one()
        result = await self.session.execute(query)
        return list(result.scalars().all()), total

    async def get_by_username(self, username: str) -> User | None:
        result = await self.session.execute(select(User).where(User.username == username))
        return result.scalar_one_or_none()

    async def get_by_email(self, email: str) -> User | None:
        result = await self.session.execute(select(User).where(User.email == email))
        return result.scalar_one_or_none()

    async def get_by_username_or_email(self, identifier: str) -> User | None:
        """
        Login accepts either a username or an email address in the same
        field (feature spec §4). A single query with OR keeps this one
        round-trip rather than two sequential lookups, and -- same as
        every other lookup this repository does for auth purposes --
        the caller (AuthService.authenticate) is responsible for never
        revealing which of the two matched, or whether either did.
        """
        result = await self.session.execute(
            select(User).where((User.username == identifier) | (User.email == identifier))
        )
        return result.scalar_one_or_none()

    async def mark_login(self, user: User) -> None:
        user.last_login_at = datetime.now(timezone.utc)
        await self.session.flush()

    async def count_active_super_admins(self, *, excluding_user_id: UUID) -> int:
        """
        Claude 1, added while verifying Claude 4's IAM package: called by
        UserManagementService._guard_last_super_admin (delete/disable/
        role-change paths) to confirm at least one OTHER active
        Super Admin would remain -- this method itself didn't exist yet
        on this repository, only the call site did. `excluding_user_id`
        is the user currently being acted on, so they don't count
        toward their own "remaining" total. Only `is_active=True`
        Super Admins count -- a disabled Super Admin can't actually log
        in and act as a fallback, so shouldn't count as "remaining"
        coverage; this matches the guard's own pre-check
        (`if ... not user.is_active: return`, i.e. the guard only
        applies to a currently-active Super Admin in the first place).
        Not otherwise reviewed by whoever owns this file -- flagged for
        confirmation, not applied silently.
        """
        result = await self.session.execute(
            select(func.count())
            .select_from(User)
            .where(User.role == "super_admin", User.is_active.is_(True), User.id != excluding_user_id)
        )
        return result.scalar_one()
