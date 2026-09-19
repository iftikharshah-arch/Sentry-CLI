"""
`notifications` table -- persistent, per-user in-app notification
inbox. Written only via app.services.notifications.notification_service
.NotificationService.notify(); read via
app/repositories/notification_repository.py.

`event_type` is a plain String, not a DB CHECK constraint against
NotificationEventType (unlike ProfileModule.module_key's
CHECK-constrained approach) -- deliberately looser here: a
notification is a point-in-time record of something that already
happened, so a since-renamed/removed event type on an old row should
still display fine rather than the row itself ever becoming invalid.
The enum in app/services/notifications/event_types.py is enforced at
the write side (NotificationService.notify() only accepts a real
NotificationEventType), which is where it actually matters.

`event_metadata` (not `metadata` -- that name collides with
SQLAlchemy's own Base.metadata attribute, same reason
audit_log.py's equivalent column is also not literally named
`metadata`) carries small, structured, event-specific extras (e.g.
{"scan_id": ..., "severity": "critical"}) for the frontend to use
without needing a second fetch -- kept as a plain nullable JSON blob
rather than per-event-type columns, consistent with
NotificationPreference.muted_event_types' own reasoning for using
JSON over a rigid schema.

`read_at` (nullable timestamp) rather than a plain `read` boolean --
lets "unread count" queries and "mark read" both stay a single
column, and preserves *when* something was read for free if that's
ever useful, at zero extra cost over a boolean.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, TIMESTAMP, ForeignKey, Index, String, Text, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class Notification(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "notifications"
    __table_args__ = (
        # Every read-side query (list, unread-count, mark-all-read) is
        # scoped to `user_id` first, ordered by `created_at` -- this
        # composite index serves both without a second index needed.
        Index("idx_notifications_user_id_created_at", "user_id", "created_at"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    body: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Relative frontend route (e.g. "/scans/{id}") the notification
    # should navigate to when clicked -- never an absolute URL, same
    # posture as every other in-app link in this codebase.
    link: Mapped[str | None] = mapped_column(String(512), nullable=True)
    event_metadata: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    read_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )
