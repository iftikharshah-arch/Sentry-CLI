"""
`password_history` table -- added by 0007_account_lockout_and_email_change
(Claude A, Identity/Auth Phase 2).

Stores the last `Settings.PASSWORD_HISTORY_SIZE` password hashes per
user (oldest pruned beyond that), checked by AuthService.change_password
and PasswordResetService.reset_password before accepting a new password,
so "prevent password reuse if password history exists" (feature spec §2)
has real history to check against -- this table IS that history.

`ON DELETE CASCADE`: a user's password history has no purpose once the
user itself is hard-deleted (unlike audit_logs, which deliberately
survives user deletion for the audit trail's sake -- this is a
security control, not a compliance record).
"""

import uuid
from datetime import datetime

from sqlalchemy import TIMESTAMP, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class PasswordHistory(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "password_history"
    __table_args__ = (Index("idx_password_history_user_id", "user_id"),)

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )
