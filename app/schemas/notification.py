"""Notification schemas -- see app/models/notification.py for the table this mirrors."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel


class NotificationResponse(BaseModel):
    id: uuid.UUID
    event_type: str
    title: str
    body: str | None
    link: str | None
    event_metadata: dict[str, Any] | None
    read: bool
    created_at: datetime


class UnreadCountResponse(BaseModel):
    unread_count: int


class MarkAllReadResponse(BaseModel):
    marked_read: int


class NotificationPreferencesResponse(BaseModel):
    """
    `available_event_types` is echoed back alongside `muted_event_types`
    so the Settings UI can render one toggle per known event type
    without hard-coding that list separately from the backend's
    NotificationEventType enum (app/services/notifications/event_types.py) --
    a new event type added there automatically appears here too.
    """

    muted_event_types: list[str]
    available_event_types: list[str]


class UpdateNotificationPreferencesRequest(BaseModel):
    muted_event_types: list[str]
