"""
Notification routes -- GET /api/v1/notifications, GET
/notifications/unread-count, POST /notifications/{id}/read, POST
/notifications/read-all, GET/PUT /notifications/preferences.

Every route here is scoped to the caller's own notifications only --
there is no admin/cross-user notification listing, unlike audit-logs.
Just `Depends(get_current_user)`, no `require_permission`: everyone
has notifications, and there is nothing here more sensitive than what
the user already has access to via the resource each notification
links to (e.g. a "scan completed" notification doesn't expose
anything GET /scans/{id} wouldn't).
"""

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundError
from app.db.session import get_db_session
from app.models.user import User
from app.repositories.notification_preference_repository import NotificationPreferenceRepository
from app.repositories.notification_repository import NotificationRepository
from app.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, PaginatedResponse
from app.schemas.notification import (
    MarkAllReadResponse,
    NotificationPreferencesResponse,
    NotificationResponse,
    UnreadCountResponse,
    UpdateNotificationPreferencesRequest,
)
from app.security.dependencies import get_current_user
from app.services.notifications.event_types import NotificationEventType

router = APIRouter(prefix="/notifications", tags=["notifications"])


def _to_response(notification) -> NotificationResponse:
    return NotificationResponse(
        id=notification.id,
        event_type=notification.event_type,
        title=notification.title,
        body=notification.body,
        link=notification.link,
        event_metadata=notification.event_metadata,
        read=notification.read_at is not None,
        created_at=notification.created_at,
    )


@router.get(
    "",
    response_model=PaginatedResponse[NotificationResponse],
    summary="List your notifications",
)
async def list_notifications(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    unread_only: bool = Query(default=False),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedResponse[NotificationResponse]:
    repo = NotificationRepository(session)
    notifications, total = await repo.list_for_user_paginated(
        user.id, page=page, page_size=page_size, unread_only=unread_only
    )
    items = [_to_response(n) for n in notifications]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


@router.get(
    "/unread-count",
    response_model=UnreadCountResponse,
    summary="Count your unread notifications",
)
async def get_unread_count(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> UnreadCountResponse:
    repo = NotificationRepository(session)
    count = await repo.count_unread(user.id)
    return UnreadCountResponse(unread_count=count)


@router.post(
    "/{notification_id}/read",
    response_model=NotificationResponse,
    summary="Mark one notification as read",
    responses={404: {"description": "Notification not found or not owned by the caller."}},
)
async def mark_notification_read(
    notification_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> NotificationResponse:
    repo = NotificationRepository(session)
    notification = await repo.get_by_id_for_user(notification_id, user.id)
    if notification is None:
        # Same "not found" vs "not yours" indistinguishable-404 as
        # AuthService.revoke_session -- see NotificationRepository.
        raise NotFoundError("Notification not found.")

    notification = await repo.mark_read(notification)
    await session.commit()
    return _to_response(notification)


@router.post(
    "/read-all",
    response_model=MarkAllReadResponse,
    summary="Mark all of your notifications as read",
)
async def mark_all_notifications_read(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> MarkAllReadResponse:
    repo = NotificationRepository(session)
    marked = await repo.mark_all_read(user.id)
    await session.commit()
    return MarkAllReadResponse(marked_read=marked)


@router.get(
    "/preferences",
    response_model=NotificationPreferencesResponse,
    summary="Your notification preferences (which event types are muted)",
)
async def get_notification_preferences(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> NotificationPreferencesResponse:
    muted = await NotificationPreferenceRepository(session).get_muted_for_user(user.id)
    return NotificationPreferencesResponse(
        muted_event_types=sorted(muted),
        available_event_types=[t.value for t in NotificationEventType],
    )


@router.put(
    "/preferences",
    response_model=NotificationPreferencesResponse,
    summary="Replace your notification preferences",
)
async def update_notification_preferences(
    body: UpdateNotificationPreferencesRequest,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> NotificationPreferencesResponse:
    """
    Full-replace semantics (like PUT /users/{id}, not a PATCH-style
    merge) -- the Settings UI always submits the complete toggle state
    of every known event type at once, so there's no partial-update
    case to support. Unknown event-type strings are dropped rather
    than rejected: a slightly stale frontend sending a since-removed
    event type shouldn't 400, it should just have nothing to mute.
    """
    known = {t.value for t in NotificationEventType}
    muted = sorted(set(body.muted_event_types) & known)

    preference_repo = NotificationPreferenceRepository(session)
    await preference_repo.set_muted_for_user(user.id, muted)
    await session.commit()

    return NotificationPreferencesResponse(
        muted_event_types=muted,
        available_event_types=[t.value for t in NotificationEventType],
    )
