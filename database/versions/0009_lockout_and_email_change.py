"""
Renumbered by Claude E (integration): authored as "0007" against a
pre-Asset/pre-CVE-Knowledge baseline; that slot and the next one were
already taken by 0007_asset_mgmt_scheduling and
0008_cve_knowledge_center by the time this landed. No table this
migration touches (users, refresh_tokens, password_history,
account_tokens) overlaps either of those, so this is a safe,
purely-sequential renumbering with no content change below.
0007_lockout_and_email_change

Claude A / Identity, Authentication & User Management Phase 2. Adds
everything the expanded auth feature set needs beyond what
0005_iam_rbac_and_audit / 0006_must_change_password already established:

  users:
    - failed_login_count, locked_until  -- account lockout / progressive
      backoff (AuthService.authenticate), complementing the existing
      IP-based rate limiter.
    - pending_email                     -- email-change verification
      workflow (Profile Management).

  refresh_tokens:
    - ip_address, user_agent, last_used_at -- Session Management
      (GET /auth/sessions needs something to show besides an opaque id).

  password_history (new table):
    - last N password hashes per user, checked to block reuse on
      change-password/reset-password (feature spec section 2/6).

  account_tokens (new table):
    - single-use, expiring tokens backing both Forgot Password's reset
      token and the email-change verification token (one table, a
      `purpose` column distinguishes them -- see app/models/account_token.py).

All new columns are nullable or have a server_default, and all new
tables are additive -- no existing row's meaning changes, no existing
column is dropped or narrowed. Safe to run against a database that
already has real users/sessions in it.

Revision ID: 0007_lockout_and_email_change
Revises: 0006_must_change_password
Create Date: 2026-08-01
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009_lockout_and_email_change"
down_revision: str | None = "0008_cve_knowledge_center"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # --- users ---
    op.add_column(
        "users",
        sa.Column("failed_login_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
    )
    op.add_column("users", sa.Column("locked_until", sa.TIMESTAMP(timezone=True), nullable=True))
    op.add_column("users", sa.Column("pending_email", sa.String(length=255), nullable=True))

    # --- refresh_tokens ---
    op.add_column("refresh_tokens", sa.Column("ip_address", sa.String(length=45), nullable=True))
    op.add_column("refresh_tokens", sa.Column("user_agent", sa.String(length=512), nullable=True))
    op.add_column("refresh_tokens", sa.Column("last_used_at", sa.TIMESTAMP(timezone=True), nullable=True))

    # --- password_history ---
    op.create_table(
        "password_history",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("idx_password_history_user_id", "password_history", ["user_id"])

    # --- account_tokens ---
    op.create_table(
        "account_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=255), nullable=False, unique=True),
        sa.Column("expires_at", sa.TIMESTAMP(timezone=True), nullable=False),
        sa.Column("used_at", sa.TIMESTAMP(timezone=True), nullable=True),
        sa.Column("token_metadata", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("idx_account_tokens_user_id", "account_tokens", ["user_id"])
    op.create_index("idx_account_tokens_token_hash", "account_tokens", ["token_hash"])


def downgrade() -> None:
    op.drop_index("idx_account_tokens_token_hash", table_name="account_tokens")
    op.drop_index("idx_account_tokens_user_id", table_name="account_tokens")
    op.drop_table("account_tokens")

    op.drop_index("idx_password_history_user_id", table_name="password_history")
    op.drop_table("password_history")

    op.drop_column("refresh_tokens", "last_used_at")
    op.drop_column("refresh_tokens", "user_agent")
    op.drop_column("refresh_tokens", "ip_address")

    op.drop_column("users", "pending_email")
    op.drop_column("users", "locked_until")
    op.drop_column("users", "failed_login_count")
