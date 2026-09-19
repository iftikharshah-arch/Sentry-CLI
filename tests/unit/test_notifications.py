"""
Tests for the persistent Notifications inbox: NotificationRepository
and NotificationService (app/repositories/notification_repository.py,
app/services/notifications/notification_service.py).

Uses the real repository/service against a real DB session, same
convention as test_auth_service.py -- not a hand-mirrored fake.
"""

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User
from app.repositories.notification_repository import NotificationRepository
from app.services.notifications.event_types import NotificationEventType
from app.services.notifications.notification_service import NotificationService


@pytest.fixture
def notification_repo(db_session: AsyncSession) -> NotificationRepository:
    return NotificationRepository(db_session)


@pytest.fixture
def notification_service(db_session: AsyncSession) -> NotificationService:
    return NotificationService(db_session)


class TestNotify:
    @pytest.mark.asyncio
    async def test_notify_persists_a_row_visible_to_the_owning_user(
        self, notification_service: NotificationService, notification_repo: NotificationRepository,
        admin_user: User, db_session: AsyncSession,
    ):
        await notification_service.notify(
            user_id=admin_user.id,
            event_type=NotificationEventType.SCAN_COMPLETED,
            title="Scan of example.com finished",
            body="Status: COMPLETED. 13 module(s) ran.",
            link="/scans/abc",
            metadata={"scan_id": "abc"},
        )
        await db_session.commit()

        items, total = await notification_repo.list_for_user_paginated(admin_user.id, page=1, page_size=20)
        assert total == 1
        assert items[0].title == "Scan of example.com finished"
        assert items[0].event_type == NotificationEventType.SCAN_COMPLETED.value
        assert items[0].read_at is None

    @pytest.mark.asyncio
    async def test_notify_does_not_commit_itself(
        self, notification_service: NotificationService, admin_user: User, db_session: AsyncSession,
    ):
        """
        Mirrors AuditLogRepository.add's own contract: notify() only
        flushes. A caller that never commits should see the write
        vanish on rollback, same as every other repository.add() in
        this codebase (see AuthService._log's docstring).
        """
        await notification_service.notify(
            user_id=admin_user.id,
            event_type=NotificationEventType.USER_ACCOUNT_CREATED,
            title="Welcome",
        )
        await db_session.rollback()

        repo = NotificationRepository(db_session)
        _, total = await repo.list_for_user_paginated(admin_user.id, page=1, page_size=20)
        assert total == 0


class TestPreferenceGating:
    @pytest.mark.asyncio
    async def test_muted_event_type_is_a_silent_no_op(
        self, notification_repo: NotificationRepository, admin_user: User, db_session: AsyncSession,
    ):
        """
        Settings expansion, Notification Settings: a user who's muted
        an event type should get no row for it, but the trigger call
        site (which never checks notify()'s return value) shouldn't
        see anything resembling an error either.
        """
        from app.repositories.notification_preference_repository import NotificationPreferenceRepository

        preference_repo = NotificationPreferenceRepository(db_session)
        await preference_repo.set_muted_for_user(
            admin_user.id, [NotificationEventType.SCAN_COMPLETED.value]
        )
        await db_session.commit()

        service = NotificationService(db_session, preference_repo=preference_repo)
        muted_result = await service.notify(
            user_id=admin_user.id, event_type=NotificationEventType.SCAN_COMPLETED, title="Should not persist"
        )
        unmuted_result = await service.notify(
            user_id=admin_user.id, event_type=NotificationEventType.REPORT_GENERATED, title="Should persist"
        )
        await db_session.commit()

        assert muted_result is None
        assert unmuted_result is not None

        _, total = await notification_repo.list_for_user_paginated(admin_user.id, page=1, page_size=20)
        assert total == 1

    @pytest.mark.asyncio
    async def test_a_user_with_no_preference_row_has_nothing_muted(
        self, notification_service: NotificationService, admin_user: User, db_session: AsyncSession,
    ):
        """No PUT /notifications/preferences call ever made -- default is everything enabled (model docstring)."""
        result = await notification_service.notify(
            user_id=admin_user.id, event_type=NotificationEventType.USER_ACCOUNT_CREATED, title="Welcome"
        )
        assert result is not None
    @pytest.mark.asyncio
    async def test_unread_only_filter_and_count_agree(
        self, notification_service: NotificationService, notification_repo: NotificationRepository,
        admin_user: User, db_session: AsyncSession,
    ):
        first = await notification_service.notify(
            user_id=admin_user.id, event_type=NotificationEventType.SCAN_COMPLETED, title="First"
        )
        await notification_service.notify(
            user_id=admin_user.id, event_type=NotificationEventType.SCAN_COMPLETED, title="Second"
        )
        await db_session.commit()

        assert await notification_repo.count_unread(admin_user.id) == 2

        await notification_repo.mark_read(first)
        await db_session.commit()

        assert await notification_repo.count_unread(admin_user.id) == 1
        unread_items, unread_total = await notification_repo.list_for_user_paginated(
            admin_user.id, page=1, page_size=20, unread_only=True
        )
        assert unread_total == 1
        assert unread_items[0].title == "Second"


class TestMarkRead:
    @pytest.mark.asyncio
    async def test_mark_read_is_idempotent(
        self, notification_service: NotificationService, notification_repo: NotificationRepository,
        admin_user: User, db_session: AsyncSession,
    ):
        notification = await notification_service.notify(
            user_id=admin_user.id, event_type=NotificationEventType.REPORT_GENERATED, title="Report ready"
        )
        await db_session.commit()

        await notification_repo.mark_read(notification)
        first_read_at = notification.read_at
        assert first_read_at is not None

        await notification_repo.mark_read(notification)
        assert notification.read_at == first_read_at  # unchanged on a second call, not bumped again

    @pytest.mark.asyncio
    async def test_mark_all_read_only_touches_the_owning_user(
        self, notification_service: NotificationService, notification_repo: NotificationRepository,
        admin_user: User, db_session: AsyncSession,
    ):
        other = User(username="other", email="other@example.com", password_hash="x", role="standard_user")
        db_session.add(other)
        await db_session.flush()

        await notification_service.notify(
            user_id=admin_user.id, event_type=NotificationEventType.SCAN_COMPLETED, title="Mine"
        )
        await notification_service.notify(
            user_id=other.id, event_type=NotificationEventType.SCAN_COMPLETED, title="Not mine"
        )
        await db_session.commit()

        marked = await notification_repo.mark_all_read(admin_user.id)
        await db_session.commit()

        assert marked == 1
        assert await notification_repo.count_unread(admin_user.id) == 0
        assert await notification_repo.count_unread(other.id) == 1

    @pytest.mark.asyncio
    async def test_get_by_id_for_user_is_none_for_a_different_users_notification(
        self, notification_service: NotificationService, notification_repo: NotificationRepository,
        admin_user: User, db_session: AsyncSession,
    ):
        other = User(username="other2", email="other2@example.com", password_hash="x", role="standard_user")
        db_session.add(other)
        await db_session.flush()

        notification = await notification_service.notify(
            user_id=other.id, event_type=NotificationEventType.SCAN_COMPLETED, title="Not yours"
        )
        await db_session.commit()

        assert await notification_repo.get_by_id_for_user(notification.id, admin_user.id) is None
        assert await notification_repo.get_by_id_for_user(notification.id, other.id) is not None
