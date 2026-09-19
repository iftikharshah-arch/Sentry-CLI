"""0006_must_change_password

Closes the last remaining gap in IAM_AND_RBAC.md §6: `must_change_password`
was returned by the reset-password response since migration 0004 but never
actually stored or enforced anywhere.

Adds `users.must_change_password` (default false). Set to true by
UserManagementService whenever an admin sets a password the account
holder didn't choose themselves (create_user, reset_password) --
cleared to false the moment the user successfully changes it via
AuthService.change_password. Existing rows default to false: nobody
currently logged in should suddenly be forced into a password-change
flow they weren't already expecting as a result of this migration
running.

Revision ID: 0006_must_change_password
Revises: 0005_iam_rbac_and_audit
Create Date: 2026-07-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_must_change_password"
down_revision: str | None = "0005_iam_rbac_and_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("must_change_password", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )


def downgrade() -> None:
    op.drop_column("users", "must_change_password")
