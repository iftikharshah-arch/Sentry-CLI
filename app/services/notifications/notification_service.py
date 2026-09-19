"""
Notification service -- the single call `notify()` every trigger point
(orchestrator, scheduler, report generation, user creation) goes
through to write a persistent in-app notification. Mirrors
AuthService's own `_log` + caller-commits pattern (see that file's
docstring): `notify()` only flushes, it never commits -- the caller
already owns a broader unit of work and commits once at the end of
that, same reasoning as AuditLogRepository.add.

Scope note: this round wires persistence + trigger call sites for
in-app notifications only. app/services/notifications/email_provider.py
already exists as separate transport and is intentionally NOT called
from here -- the review's "decide per-event whether it should be
in-app, email, or both" is a real per-event product decision (e.g.
does "report generated" deserve an email, or is that noisy?) that
wasn't settled going into this round, and bundling an unreviewed email
policy into this pass would be guessing at that decision rather than
implementing it. Each call site below can add an EmailProvider.send
call next to its notify() call once that's decided -- the transport
already exists, this doesn't need to change to support it.
"""

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.notification import Notification
from app.repositories.notification_preference_repository import NotificationPreferenceRepository
from app.repositories.notification_repository import NotificationRepository
from app.services.notifications.event_types import NotificationEventType


class NotificationService:
    def __init__(
        self,
        session: AsyncSession,
        notification_repo: NotificationRepository | None = None,
        preference_repo: NotificationPreferenceRepository | None = None,
    ) -> None:
        self.session = session
        self.notification_repo = notification_repo or NotificationRepository(session)
        self.preference_repo = preference_repo or NotificationPreferenceRepository(session)

    async def notify(
        self,
        *,
        user_id: uuid.UUID,
        event_type: NotificationEventType,
        title: str,
        body: str | None = None,
        link: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> Notification | None:
        """
        Returns `None` (and writes nothing) if `user_id` has muted
        `event_type` via Settings > Notification Settings -- Settings
        expansion's Notification Settings section, wired here rather
        than filtered at read time in the list endpoint, so a muted
        event never accumulates rows the user will never see (the read
        side doesn't need to know preferences exist at all).

        Every existing trigger call site (orchestrator, scheduler,
        report generation, user creation) already discards this
        return value, so making it optional doesn't require touching
        any of them -- a muted event silently becomes a no-op exactly
        where it already didn't matter what notify() returned.
        """
        muted = await self.preference_repo.get_muted_for_user(user_id)
        if event_type.value in muted:
            return None

        return await self.notification_repo.add(
            Notification(
                user_id=user_id,
                event_type=event_type.value,
                title=title,
                body=body,
                link=link,
                event_metadata=metadata,
            )
        )
