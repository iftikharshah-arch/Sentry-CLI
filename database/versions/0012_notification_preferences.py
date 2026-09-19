"""0012_notification_preferences

Settings expansion -- Notification Settings section. One row per user,
created lazily on first PUT (see NotificationPreferenceRepository); a
user who never visits this settings section simply has no row, and
`GET /notifications/preferences` returns the "everything enabled"
default in that case rather than requiring a row to exist.

NOTE: hand-written, no live Postgres instance available in this
environment -- same standing limitation noted in every migration in
this project's history.

Revision ID: 0012_notification_preferences
Revises: 0011_notifications
Create Date: 2026-08-07
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012_notification_preferences"
down_revision: str | None = "0011_notifications"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "notification_preferences",
        sa.Column(
            "id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column("muted_event_types", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
        sa.Column("updated_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index(
        "idx_notification_preferences_user_id", "notification_preferences", ["user_id"], unique=True
    )


def downgrade() -> None:
    op.drop_index("idx_notification_preferences_user_id", table_name="notification_preferences")
    op.drop_table("notification_preferences")
