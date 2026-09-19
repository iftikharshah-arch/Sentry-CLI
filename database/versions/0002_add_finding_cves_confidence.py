"""0002_add_finding_cves_confidence

ADR-0013 / DATABASE_SCHEMA.md v1.0.2: adds `confidence` (HIGH/MEDIUM/LOW)
to `finding_cves`. Confirms CURRENT_STATE.md's flag was correct:
0001_initial_schema predated ADR-0013, so this is a genuine follow-up
migration, not an edit to the first one.

Revision ID: 0002_add_finding_cves_confidence
Revises: 0001_initial_schema
Create Date: 2026-07-15

No existing data is affected -- per ADR-0013's own consequences note,
no scans have run yet in any real deployment of this schema. Still
written as a proper additive migration (not a schema rewrite) since
that's the correct habit regardless of current data volume.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_add_finding_cves_confidence"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "finding_cves",
        sa.Column("confidence", sa.String(16), nullable=False, server_default="MEDIUM"),
    )
    op.create_check_constraint(
        "ck_finding_cves_confidence", "finding_cves", "confidence IN ('HIGH','MEDIUM','LOW')"
    )
    # Drop the server_default after backfill -- new rows should always
    # specify confidence explicitly (the correlator always knows which
    # path/tier produced a match, per CVE_CORRELATION.md §5); the
    # default above exists only so this ALTER TABLE succeeds against
    # any pre-existing rows without a NULL violation.
    op.alter_column("finding_cves", "confidence", server_default=None)


def downgrade() -> None:
    op.drop_constraint("ck_finding_cves_confidence", "finding_cves", type_="check")
    op.drop_column("finding_cves", "confidence")
