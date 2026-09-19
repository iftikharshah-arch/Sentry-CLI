"""Add optional user-defined scan names.

Revision ID: 0015_scan_names
Revises: 0014_expand_profile_modules
Create Date: 2026-08-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0015_scan_names"
down_revision: str | None = "0014_expand_profile_modules"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("name", sa.String(length=120), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "name")
