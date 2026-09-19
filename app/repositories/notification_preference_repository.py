"""Notification preference repository -- see app/models/notification_preference.py for the table this backs."""

import uuid

from sqlalchemy import select

from app.models.notification_preference import NotificationPreference
from app.repositories.base import BaseRepository


class NotificationPreferenceRepository(BaseRepository[NotificationPreference]):
    model = NotificationPreference

    async def get_for_user(self, user_id: uuid.UUID) -> NotificationPreference | None:
        query = select(NotificationPreference).where(NotificationPreference.user_id == user_id)
        result = await self.session.execute(query)
        return result.scalar_one_or_none()

    async def get_muted_for_user(self, user_id: uuid.UUID) -> set[str]:
        """
        Used by NotificationService.notify() on every single
        notification write, so this stays a narrow, cheap query (just
        the muted-list column) rather than loading/returning the full
        row -- called far more often than the preferences page itself
        is opened.
        """
        preference = await self.get_for_user(user_id)
        if preference is None:
            return set()  # no row yet == nothing muted, see model docstring
        return set(preference.muted_event_types)

    async def set_muted_for_user(self, user_id: uuid.UUID, muted_event_types: list[str]) -> NotificationPreference:
        """Creates the row on first save (lazy creation, see model docstring); updates it otherwise."""
        preference = await self.get_for_user(user_id)
        if preference is None:
            preference = NotificationPreference(user_id=user_id, muted_event_types=muted_event_types)
            return await self.add(preference)

        preference.muted_event_types = muted_event_types
        await self.session.flush()
        return preference
