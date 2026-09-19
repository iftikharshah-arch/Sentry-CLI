"""
`users` table — DATABASE_SCHEMA.md §3 "users".

Originally Phase 1 (single admin). Columns below `last_login_at` were
added by migrations 0005_iam_rbac_and_audit (is_active, full_name,
updated_at) and 0006_must_change_password (must_change_password) --
this model was never updated to match at the time, which is why
`user.is_active` / `user.must_change_password` raised AttributeError
despite the database columns existing. Column types/defaults below are
copied directly from those two migrations, not re-derived.

`failed_login_count` / `locked_until` / `pending_email` were added by
0007_account_lockout_and_email_change (Claude A, Identity/Auth Phase 2).
"""

from datetime import datetime

from sqlalchemy import TIMESTAMP, Boolean, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class User(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, server_default="standard_user")
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )
    last_login_at: Mapped[datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )

    # --- added by 0005_iam_rbac_and_audit ---
    is_active: Mapped[bool] = mapped_column(Boolean(), nullable=False, server_default=text("true"))
    full_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )

    # --- added by 0006_must_change_password ---
    must_change_password: Mapped[bool] = mapped_column(
        Boolean(), nullable=False, server_default=text("false")
    )

    # --- added by 0007_account_lockout_and_email_change ---
    # Account lockout / progressive backoff (ThreatModel.md brute-force
    # mitigation, complements the IP-based rate limiter in
    # app/core/rate_limit.py -- see AuthService.authenticate).
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    locked_until: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    # Email-change verification workflow (AccountToken, purpose=email_verification):
    # `email` is not overwritten until the new address is confirmed via the
    # emailed token -- `pending_email` holds the not-yet-verified value in
    # the meantime, so a typo'd/unowned address can never silently replace
    # a working login email.
    pending_email: Mapped[str | None] = mapped_column(String(255), nullable=True)

    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
