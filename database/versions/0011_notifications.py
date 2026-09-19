"""0011_notifications

Persistent, per-user in-app notification inbox (FINAL_POLISH_REVIEW.md's
Notifications section: "decide per-event whether it should be in-app,
email, or both" -- this table is the in-app half). Sits between
0010_asset_favorited_at (current head in the main codebase at the time
this was written) and 0012_notification_preferences.py (already
delivered separately, and already written with
down_revision="0011_notifications" -- this migration's revision id is
fixed to match that, not chosen independently).

NOTE: hand-written, no live Postgres instance available in this
environment -- same standing limitation noted in every migration in
this project's history. Needs a real `alembic upgrade head` smoke test
before merge, same as every prior migration.

Revision ID: 0011_notifications
Revises: 0010_asset_favorited_at
Create Date: 2026-08-07
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0011_notifications"
down_revision: str | None = "0010_asset_favorited_at"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "notifications",
        sa.Column(
            "id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("body", sa.Text(), nullable=True),
        sa.Column("link", sa.String(length=512), nullable=True),
        sa.Column("event_metadata", sa.JSON(), nullable=True),
        sa.Column("read_at", sa.TIMESTAMP(timezone=True), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index(
        "idx_notifications_user_id_created_at", "notifications", ["user_id", "created_at"]
    )


def downgrade() -> None:
    op.drop_index("idx_notifications_user_id_created_at", table_name="notifications")
    op.drop_table("notifications")
