"""0005_iam_rbac_and_audit

Claude 2 (Authentication & Users) scope: replaces the Phase-1
single-admin model with real multi-user RBAC, per IAM_AND_RBAC.md.

Changes to `users`:
  - `role` default changes from the old hardcoded 'admin' to
    'standard_user' (least-privilege default -- an account is only
    ever admin-equivalent because someone explicitly assigned that
    role, never by omission). A CHECK constraint pins the column to
    app.security.roles.Role's four values, so bad data can't drift in
    beneath the ORM.
  - `is_active` (default true) -- lets User Management disable an
    account without a hard delete, which would orphan that user's
    scan/target/report history and any audit_logs rows referencing
    them as actor. Login and token-refresh both reject is_active=false.
  - `full_name` (nullable) and `updated_at` (auto-touched) -- basic
    profile fields for the User Management UI; neither existed before
    because Phase 1 had exactly one user and no admin UI to edit it.

Data migration: every existing row has role='admin' (the only value
Phase 1 ever wrote). Those become 'super_admin' -- the closest
equivalent in the new role set, not 'standard_user' -- so upgrading
this migration never silently locks out the operator who was already
running the system.

New table `audit_logs`: append-only record of user/access-management
events (user.created, user.role_changed, user.disabled, auth.login_failed,
etc. -- see IAM_AND_RBAC.md §4 for the authoritative action-name list).
Both FKs use ON DELETE SET NULL rather than CASCADE: a user's audit
trail must outlive that user being deleted later, or the log becomes
deletable-by-proxy.

Revision ID: 0005_iam_rbac_and_audit
Revises: 0004_scan_lifecycle_controls
Create Date: 2026-07-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_iam_rbac_and_audit"
down_revision: str | None = "0004_scan_lifecycle_controls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ROLE_VALUES = ("super_admin", "security_analyst", "auditor", "standard_user")


def upgrade() -> None:
    # --- users: new columns first (nullable/defaulted so the ADD is safe
    # on a populated table), then backfill, then tighten constraints. ---
    op.add_column("users", sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")))
    op.add_column("users", sa.Column("full_name", sa.String(255), nullable=True))
    op.add_column(
        "users",
        sa.Column("updated_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )

    # Every existing row is the Phase-1 admin (role='admin'); migrate to
    # the new set's closest equivalent before the CHECK constraint below
    # would otherwise make 'admin' an invalid value.
    op.execute("UPDATE users SET role = 'super_admin' WHERE role = 'admin'")

    op.alter_column("users", "role", server_default="standard_user")
    op.create_check_constraint(
        "ck_users_role_valid",
        "users",
        f"role IN ({', '.join(repr(v) for v in _ROLE_VALUES)})",
    )

    # --- audit_logs ---
    op.create_table(
        "audit_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column(
            "actor_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column(
            "target_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("resource_type", sa.String(64), nullable=True),
        sa.Column("resource_id", sa.String(64), nullable=True),
        sa.Column("ip_address", sa.String(45), nullable=True),
        sa.Column("user_agent", sa.String(512), nullable=True),
        sa.Column("event_metadata", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("idx_audit_logs_actor_user_id", "audit_logs", ["actor_user_id"])
    op.create_index("idx_audit_logs_created_at", "audit_logs", ["created_at"])
    op.create_index("idx_audit_logs_action", "audit_logs", ["action"])


def downgrade() -> None:
    op.drop_index("idx_audit_logs_action", table_name="audit_logs")
    op.drop_index("idx_audit_logs_created_at", table_name="audit_logs")
    op.drop_index("idx_audit_logs_actor_user_id", table_name="audit_logs")
    op.drop_table("audit_logs")

    op.drop_constraint("ck_users_role_valid", "users", type_="check")
    op.execute("UPDATE users SET role = 'admin' WHERE role = 'super_admin'")
    op.alter_column("users", "role", server_default="admin")

    op.drop_column("users", "updated_at")
    op.drop_column("users", "full_name")
    op.drop_column("users", "is_active")
