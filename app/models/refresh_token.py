"""
`refresh_tokens` table — DATABASE_SCHEMA.md §3 "refresh_tokens".

`ip_address` / `user_agent` / `last_used_at` were added by
0007_account_lockout_and_email_change (Claude A, Identity/Auth Phase 2)
to support Session Management (GET /auth/sessions): a refresh token
*is* a session in this architecture (ADR-0004 rotation model), so
listing "active sessions" means listing this user's non-revoked,
non-expired rows here, and these three columns are what makes that
listing meaningful to a human (which device/browser, roughly when) --
without them every session would render identically opaque.
"""

import uuid
from datetime import datetime

from sqlalchemy import TIMESTAMP, UUID, Boolean, ForeignKey, Index, String, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class RefreshToken(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "refresh_tokens"
    __table_args__ = (Index("idx_refresh_tokens_user_id", "user_id"),)

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    # Never store the raw token — only its hash. Comparison is done by
    # hashing the incoming token and looking up the hash.
    token_hash: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )

    # --- added by 0007_account_lockout_and_email_change ---
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)  # IPv6 max length
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)

    user: Mapped["User"] = relationship(back_populates="refresh_tokens")

