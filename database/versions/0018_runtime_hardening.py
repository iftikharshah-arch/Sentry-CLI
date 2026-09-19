"""Persist scan events and add report-job leases.

Revision ID: 0018_runtime_hardening
Revises: 0017_report_jobs
Create Date: 2026-08-08
"""
from collections.abc import Sequence
import sqlalchemy as sa
from alembic import op

revision: str = "0018_runtime_hardening"
down_revision: str | None = "0017_report_jobs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("report_jobs", sa.Column("claimed_by", sa.String(64), nullable=True))
    op.add_column("report_jobs", sa.Column("lease_expires_at", sa.TIMESTAMP(timezone=True), nullable=True))
    op.create_index("ix_report_jobs_claimable", "report_jobs", ["status", "lease_expires_at"])
    op.create_table(
        "scan_events",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("scan_id", sa.UUID(), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_id", "sequence", name="uq_scan_events_scan_sequence"),
    )
    op.create_index("ix_scan_events_scan_sequence", "scan_events", ["scan_id", "sequence"])


def downgrade() -> None:
    op.drop_table("scan_events")
    op.drop_index("ix_report_jobs_claimable", table_name="report_jobs")
    op.drop_column("report_jobs", "lease_expires_at")
    op.drop_column("report_jobs", "claimed_by")
