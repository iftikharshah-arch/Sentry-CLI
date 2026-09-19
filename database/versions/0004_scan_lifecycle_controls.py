"""0004_scan_lifecycle_controls

Claude 1 / Scan Engine & Orchestration workstream: adds the columns
needed for Pause/Resume and one-time Scheduled Scan, and widens
`ck_scans_status` to admit the two new non-terminal states this
introduces (SCHEDULED, PAUSED). No existing status value's meaning
changes, and no data migration is needed -- per the same reasoning
0002/0003 used, no scans have run against a real deployment of this
schema yet, so there is no existing `scans` data to backfill.

New columns, all on `scans`:
- `pause_requested`     boolean, default false  -- mirrors the existing
  `cancellation_requested` pattern (checked between modules only).
- `paused_at`           timestamptz, nullable   -- set when a scan
  actually enters PAUSED; cleared on resume once its duration has been
  folded into `total_paused_seconds`.
- `total_paused_seconds` smallint, default 0    -- accumulated across
  every pause/resume cycle, so elapsed-time reporting reflects active
  scanning time rather than wall-clock time.
- `scheduled_at`        timestamptz, nullable   -- NULL preserves the
  existing "run immediately" behavior; set, it defers orchestration
  (see app/api/v1/scans.py's _run_scheduled_scan).

Revision ID: 0004_scan_lifecycle_controls
Revises: 0003_scans_completed_at_idx
Create Date: 2026-07-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_scan_lifecycle_controls"
down_revision: str | None = "0003_scans_completed_at_idx"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OLD_STATUSES = "('PENDING','RUNNING','COMPLETED','COMPLETED_WITH_ERRORS','CANCELLED','FAILED')"
_NEW_STATUSES = (
    "('PENDING','SCHEDULED','RUNNING','PAUSED',"
    "'COMPLETED','COMPLETED_WITH_ERRORS','CANCELLED','FAILED')"
)


def upgrade() -> None:
    op.add_column(
        "scans",
        sa.Column("pause_requested", sa.Boolean, nullable=False, server_default=sa.text("false")),
    )
    op.add_column("scans", sa.Column("paused_at", sa.TIMESTAMP(timezone=True), nullable=True))
    op.add_column(
        "scans",
        sa.Column("total_paused_seconds", sa.SmallInteger, nullable=False, server_default="0"),
    )
    op.add_column("scans", sa.Column("scheduled_at", sa.TIMESTAMP(timezone=True), nullable=True))
    op.create_index("idx_scans_scheduled_at", "scans", ["scheduled_at"])

    op.drop_constraint("ck_scans_status", "scans", type_="check")
    op.create_check_constraint("ck_scans_status", "scans", f"status IN {_NEW_STATUSES}")


def downgrade() -> None:
    # Any row currently in a state this migration introduced must be
    # normalized before the old, narrower CHECK constraint can be
    # restored, or the DROP+CREATE below fails against real data.
    # SCHEDULED scans have not started -- CANCELLED is the honest
    # equivalent. PAUSED scans have started -- RUNNING is the honest
    # equivalent (a downgrade has no way to represent "paused" so this
    # is a best-effort, not lossless, reversal).
    op.execute("UPDATE scans SET status = 'CANCELLED' WHERE status = 'SCHEDULED'")
    op.execute("UPDATE scans SET status = 'RUNNING' WHERE status = 'PAUSED'")

    op.drop_constraint("ck_scans_status", "scans", type_="check")
    op.create_check_constraint("ck_scans_status", "scans", f"status IN {_OLD_STATUSES}")

    op.drop_index("idx_scans_scheduled_at", table_name="scans")
    op.drop_column("scans", "scheduled_at")
    op.drop_column("scans", "total_paused_seconds")
    op.drop_column("scans", "paused_at")
    op.drop_column("scans", "pause_requested")
