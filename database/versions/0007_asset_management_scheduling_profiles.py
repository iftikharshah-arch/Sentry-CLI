"""0007_asset_mgmt_scheduling

Creates all tables for the Asset Management, Scheduling, and Scan
Profile backends (Phase 2, Claude B ownership):
  assets, asset_groups, asset_tags, asset_group_members, asset_tag_links,
  asset_notes, asset_history, scan_profiles, profile_modules,
  profile_settings, schedules.

Contracts: docs/ASSET_API_CONTRACT.md, docs/SCHEDULING_API_CONTRACT.md,
docs/SCAN_PROFILE_API_CONTRACT.md (also delivered to Claude C separately).

NOTE: hand-written against the SQLAlchemy models in app/models/asset.py,
app/models/asset_note.py, app/models/asset_history.py,
app/models/schedule.py, app/models/scan_profile.py -- no live Postgres
instance available in this environment to autogenerate/verify against
(same standing limitation noted in 0001_initial_schema.py). Column-by-
column matches those model files; still needs a real `alembic upgrade
head` smoke test before merge, consistent with how prior migrations in
this project have flagged the same gap.

Revision ID: 0007_asset_mgmt_scheduling
Revises: 0006_must_change_password
Create Date: 2026-08-01
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007_asset_mgmt_scheduling"  # shortened from the filename's full name -- alembic_version.version_num is VARCHAR(32), and the natural full name is 41 chars
down_revision: str | None = "0006_must_change_password"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_VALID_ENVIRONMENTS = "('production', 'staging', 'development', 'test')"
_VALID_RECURRENCE_TYPES = "('once', 'daily', 'weekly', 'monthly', 'custom')"
_VALID_SCHEDULE_STATUSES = "('active', 'paused', 'cancelled', 'completed')"
# Mirrors app/scanners/registry.py exactly -- see app/models/scan_profile.py's
# own comment for the "keep in sync by hand" caveat.
_VALID_MODULE_KEYS = (
    "'dns_scanner', 'port_scanner', 'service_scanner', 'technology_scanner', "
    "'header_scanner', 'security_header_scanner', 'tls_scanner', 'robots_scanner', "
    "'directory_scanner', 'sensitive_file_scanner', 'sqli_scanner', 'xss_scanner', "
    "'http_method_scanner', 'open_redirect_scanner', 'email_security_scanner', "
    "'api_security_scanner'"
)


def upgrade() -> None:
    op.create_table(
        "scan_profiles",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column(
            "updated_at",
            sa.TIMESTAMP(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
            server_onupdate=sa.text("now()"),
        ),
        sa.UniqueConstraint("name", "owner_id", name="uq_scan_profiles_name_owner"),
    )

    op.create_table(
        "profile_modules",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column("profile_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_profiles.id", ondelete="CASCADE"), nullable=False),
        sa.Column("module_key", sa.String(64), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.UniqueConstraint("profile_id", "module_key", name="uq_profile_modules_profile_module"),
        sa.CheckConstraint(f"module_key IN ({_VALID_MODULE_KEYS})", name="ck_profile_modules_module_key"),
    )

    op.create_table(
        "profile_settings",
        sa.Column("profile_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_profiles.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("port_scan_ports", postgresql.ARRAY(sa.Integer()), nullable=True),
        sa.Column("directory_wordlist", sa.String(255), nullable=True),
        sa.Column("concurrency_override", sa.Integer(), nullable=True),
    )

    op.create_table(
        "assets",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("targets.id"), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("environment", sa.String(32), nullable=True),
        sa.Column("is_favorite", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("is_archived", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("archived_at", sa.TIMESTAMP(timezone=True), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column(
            "updated_at",
            sa.TIMESTAMP(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
            server_onupdate=sa.text("now()"),
        ),
        sa.UniqueConstraint("target_id", name="uq_assets_target_id"),
        sa.CheckConstraint(f"environment IS NULL OR environment IN {_VALID_ENVIRONMENTS}", name="ck_assets_environment"),
    )
    op.create_index("idx_assets_owner_id", "assets", ["owner_id"])
    op.create_index("idx_assets_is_archived", "assets", ["is_archived"])

    op.create_table(
        "asset_groups",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("idx_asset_groups_owner_id", "asset_groups", ["owner_id"])

    op.create_table(
        "asset_tags",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("color", sa.String(16), nullable=True),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.UniqueConstraint("name", "owner_id", name="uq_asset_tags_name_owner"),
    )

    op.create_table(
        "asset_group_members",
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("group_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("asset_groups.id", ondelete="CASCADE"), primary_key=True),
    )

    op.create_table(
        "asset_tag_links",
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("tag_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("asset_tags.id", ondelete="CASCADE"), primary_key=True),
    )

    op.create_table(
        "asset_notes",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("author_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("idx_asset_notes_asset_id", "asset_notes", ["asset_id"])

    op.create_table(
        "asset_history",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("idx_asset_history_asset_id_created_at", "asset_history", ["asset_id", "created_at"])

    op.create_table(
        "schedules",
        sa.Column("id", postgresql.UUID(as_uuid=True), server_default=sa.text("gen_random_uuid()"), primary_key=True),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id"), nullable=False),
        sa.Column("profile_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_profiles.id"), nullable=True),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("recurrence_type", sa.String(16), nullable=False),
        sa.Column("cron_expression", sa.String(128), nullable=True),
        sa.Column("run_at", sa.TIMESTAMP(timezone=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default=sa.text("'active'")),
        sa.Column("last_run_scan_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scans.id"), nullable=True),
        sa.Column("last_run_at", sa.TIMESTAMP(timezone=True), nullable=True),
        sa.Column("last_run_status", sa.String(32), nullable=True),
        sa.Column("retry_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column(
            "updated_at",
            sa.TIMESTAMP(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
            server_onupdate=sa.text("now()"),
        ),
        sa.CheckConstraint(f"recurrence_type IN {_VALID_RECURRENCE_TYPES}", name="ck_schedules_recurrence_type"),
        sa.CheckConstraint(f"status IN {_VALID_SCHEDULE_STATUSES}", name="ck_schedules_status"),
        sa.CheckConstraint(
            "(recurrence_type = 'custom' AND cron_expression IS NOT NULL) "
            "OR (recurrence_type != 'custom' AND cron_expression IS NULL)",
            name="ck_schedules_cron_expression_matches_recurrence",
        ),
    )
    op.create_index("idx_schedules_owner_id", "schedules", ["owner_id"])
    op.create_index("idx_schedules_status_run_at", "schedules", ["status", "run_at"])
    op.create_index("idx_schedules_asset_id", "schedules", ["asset_id"])


def downgrade() -> None:
    # Reverse FK dependency order.
    op.drop_table("schedules")
    op.drop_table("asset_history")
    op.drop_table("asset_notes")
    op.drop_table("asset_tag_links")
    op.drop_table("asset_group_members")
    op.drop_table("asset_tags")
    op.drop_table("asset_groups")
    op.drop_table("assets")
    op.drop_table("profile_settings")
    op.drop_table("profile_modules")
    op.drop_table("scan_profiles")
