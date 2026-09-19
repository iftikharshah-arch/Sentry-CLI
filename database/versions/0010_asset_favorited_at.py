"""0010_asset_favorited_at

Adds `assets.favorited_at` -- follow-up fix (Claude B, flagged by
Claude E during r5's review of DASHBOARD_ADDITIONS_API_CONTRACT.md):
the dashboard's `favorite_assets` field is documented as "most-
recently-favorited first," but there was no column to actually support
that ordering -- only `updated_at`, which moves on any edit, not just
favoriting.

NOTE: hand-written, no live Postgres instance available in this
environment to autogenerate/verify against -- same standing limitation
as every migration in this project's history.

Revision ID: 0010_asset_favorited_at
Revises: 0009_lockout_and_email_change
Create Date: 2026-08-01
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010_asset_favorited_at"
down_revision: str | None = "0009_lockout_and_email_change"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("favorited_at", sa.TIMESTAMP(timezone=True), nullable=True))
    # Backfill: any asset already favorited before this column existed
    # gets favorited_at = updated_at as a one-time best-effort estimate
    # (better than NULL -- an already-favorited asset shouldn't vanish
    # from "most recently favorited" ordering entirely just because it
    # predates this column). Not exact, but it's a one-time migration
    # cost, not an ongoing accuracy problem -- every favorite/unfavorite
    # from this point forward sets favorited_at precisely.
    op.execute("UPDATE assets SET favorited_at = updated_at WHERE is_favorite = true")


def downgrade() -> None:
    op.drop_column("assets", "favorited_at")
