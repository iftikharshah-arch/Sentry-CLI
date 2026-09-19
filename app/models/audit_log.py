"""
`audit_logs` table — IAM_AND_RBAC.md §4. Append-only: nothing in this
codebase ever UPDATEs or DELETEs a row here (see AuditLogRepository --
it exposes `add` and read methods only, no update/delete).

`actor_user_id` is nullable because some events happen before a user
is resolved (e.g. a failed login with an unknown/wrong username) or
have no human actor at all. `target_user_id` is separately nullable
and only set for events that act ON a specific user (role change,
deactivation) -- distinct from `actor_user_id` so "who did it" and
"who it was done to" are never conflated in a query.

Both FKs use ON DELETE SET NULL, not CASCADE: a user's audit trail
must survive that user later being deleted, or the audit log itself
becomes deletable-by-proxy, defeating its purpose.
"""

import uuid
from datetime import datetime

from sqlalchemy import JSON, TIMESTAMP, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class AuditLog(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("idx_audit_logs_actor_user_id", "actor_user_id"),
        Index("idx_audit_logs_created_at", "created_at"),
        Index("idx_audit_logs_action", "action"),
    )

    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # Dotted, resource.verb convention (e.g. "user.created",
    # "user.role_changed", "auth.login_failed") -- see
    # IAM_AND_RBAC.md §4 for the authoritative action-name list.
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    resource_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)  # IPv6 max length
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # Free-form event-specific detail (e.g. {"old_role": "...", "new_role": "..."}).
    # JSON, not JSONB -- matches this schema's existing convention of
    # not reaching for Postgres-specific column types without a
    # documented reason (see roles.py's note on avoiding native enums).
    event_metadata: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )
