"""Scope target identity to its owner.

Revision ID: 0019_multitenant_targets
Revises: 0018_runtime_hardening
"""

from alembic import op

revision: str = "0019_multitenant_targets"
down_revision: str | None = "0018_runtime_hardening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("uq_targets_value_target_type", "targets", type_="unique")
    op.create_unique_constraint(
        "uq_targets_owner_value_type",
        "targets",
        ["created_by", "value", "target_type"],
    )


def downgrade() -> None:
    op.drop_constraint("uq_targets_owner_value_type", "targets", type_="unique")
    op.create_unique_constraint(
        "uq_targets_value_target_type", "targets", ["value", "target_type"]
    )
