"""
`notification_preferences` table -- one row per user, only created the
first time they save a preference (GET returns the "everything
enabled" default when no row exists yet -- see
NotificationPreferenceRepository.get_muted_for_user). Backs the
Settings page's Notification Settings section, which per
FINAL_POLISH_REVIEW.md's Settings section could only be built once the
Notifications table above existed.

`id` still follows this codebase's UUID-surrogate-PK convention
(UUIDPrimaryKeyMixin, matching every other model here) rather than
using `user_id` itself as the primary key -- consistent with the rest
of this schema even though a natural one-row-per-user table would
also work with a bare FK PK.
"""

import uuid
from datetime import datetime

from sqlalchemy import JSON, TIMESTAMP, ForeignKey, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class NotificationPreference(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "notification_preferences"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    # List of NotificationEventType values the user has muted -- absent
    # from the list (the common case) means enabled. Stored as a plain
    # list, not one boolean column per event type, so adding a new
    # NotificationEventType later (see that enum's own docstring on how
    # cheap that is) never requires a migration here too.
    muted_event_types: Mapped[list[str]] = mapped_column(JSON, nullable=False, server_default=text("'[]'"))
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"), onupdate=text("now()")
    )
