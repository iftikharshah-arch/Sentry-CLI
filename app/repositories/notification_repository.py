"""Notification repository -- see app/models/notification.py for the table this backs."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select, update

from app.models.notification import Notification
from app.repositories.base import BaseRepository


class NotificationRepository(BaseRepository[Notification]):
    model = Notification

    async def list_for_user_paginated(
        self,
        user_id: uuid.UUID,
        *,
        page: int,
        page_size: int,
        unread_only: bool = False,
    ) -> tuple[list[Notification], int]:
        query = select(Notification).where(Notification.user_id == user_id)
        count_query = select(func.count()).select_from(Notification).where(Notification.user_id == user_id)

        if unread_only:
            query = query.where(Notification.read_at.is_(None))
            count_query = count_query.where(Notification.read_at.is_(None))

        count_result = await self.session.execute(count_query)
        total = count_result.scalar_one()

        query = query.order_by(Notification.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
        result = await self.session.execute(query)
        return list(result.scalars().all()), total

    async def count_unread(self, user_id: uuid.UUID) -> int:
        result = await self.session.execute(
            select(func.count())
            .select_from(Notification)
            .where(Notification.user_id == user_id, Notification.read_at.is_(None))
        )
        return result.scalar_one()

    async def get_by_id_for_user(self, notification_id: uuid.UUID, user_id: uuid.UUID) -> Notification | None:
        """
        Scoped to `user_id` in the query itself (not checked after the
        fact) -- same "not found" vs "not yours" indistinguishable-404
        posture as AuthService.revoke_session, so the 404 the route
        raises on `None` never leaks whether a given notification ID
        belongs to someone else.
        """
        result = await self.session.execute(
            select(Notification).where(Notification.id == notification_id, Notification.user_id == user_id)
        )
        return result.scalar_one_or_none()

    async def mark_read(self, notification: Notification) -> Notification:
        if notification.read_at is None:
            notification.read_at = datetime.now(timezone.utc)
            await self.session.flush()
        return notification

    async def mark_all_read(self, user_id: uuid.UUID) -> int:
        """Returns the number of previously-unread rows actually flipped, not the caller's total notification count."""
        now = datetime.now(timezone.utc)
        result = await self.session.execute(
            update(Notification)
            .where(Notification.user_id == user_id, Notification.read_at.is_(None))
            .values(read_at=now)
        )
        await self.session.flush()
        return result.rowcount or 0
