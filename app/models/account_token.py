"""
`account_tokens` table -- added by 0007_account_lockout_and_email_change
(Claude A, Identity/Auth Phase 2).

One table backs both single-use token flows this domain needs (Forgot
Password's reset token, and Profile Management's email-change
verification token) rather than two near-identical tables -- they share
every structural property: single-use, expiring, hashed-at-rest,
optionally carrying a small bit of purpose-specific metadata.
`purpose` is what tells them apart and what `AccountTokenRepository`'s
callers filter on.

Only the SHA-256 hash of the raw token is stored (identical reasoning
to `refresh_tokens.token_hash` -- see that repository's `hash_token`
docstring): the raw value is emailed to the user once and never
persisted anywhere.
"""

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import JSON, TIMESTAMP, Boolean, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class AccountTokenPurpose(StrEnum):
    PASSWORD_RESET = "password_reset"
    EMAIL_VERIFICATION = "email_verification"


class AccountToken(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "account_tokens"
    __table_args__ = (
        Index("idx_account_tokens_user_id", "user_id"),
        Index("idx_account_tokens_token_hash", "token_hash"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    # purpose-specific payload -- e.g. {"new_email": "..."} for EMAIL_VERIFICATION.
    # Never used for PASSWORD_RESET (nothing to carry beyond user_id).
    token_metadata: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )

    @property
    def is_used(self) -> bool:
        return self.used_at is not None
