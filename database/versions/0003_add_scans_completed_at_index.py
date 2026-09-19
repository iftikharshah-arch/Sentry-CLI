"""0003_add_scans_completed_at_index

Performance pass finding: three Dashboard query patterns
(app/repositories/dashboard_repository.py -- risk_trend_points'
WHERE+GROUP BY, recent_activity's ORDER BY, open_ports_last_scan's
WHERE+ORDER BY) all filter or sort on scans.completed_at, which had
no index at all. Not a pre-existing DATABASE_SCHEMA.md gap -- this
column's query load only appeared once the Dashboard feature was
built; adding the index now that the real usage pattern is known,
per that doc's own migration strategy ("one migration per schema
change").

Revision ID: 0003_add_scans_completed_at_index
Revises: 0002_add_finding_cves_confidence
Create Date: 2026-07-18
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0003_scans_completed_at_idx"
down_revision: str | None = "0002_add_finding_cves_confidence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index("idx_scans_completed_at", "scans", ["completed_at"])


def downgrade() -> None:
    op.drop_index("idx_scans_completed_at", table_name="scans")
