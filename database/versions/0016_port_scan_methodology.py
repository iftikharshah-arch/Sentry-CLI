"""Persist per-scan port methodology.

Revision ID: 0016_port_scan_methodology
Revises: 0015_scan_names
Create Date: 2026-08-08
"""
from collections.abc import Sequence
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0016_port_scan_methodology"
down_revision: str | None = "0015_scan_names"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

def upgrade() -> None:
    op.add_column("scans", sa.Column("port_scan_mode", sa.String(length=16), nullable=False, server_default="standard"))
    op.add_column("scans", sa.Column("custom_ports", postgresql.JSONB(astext_type=sa.Text()), nullable=True))
    op.create_check_constraint("ck_scans_port_scan_mode", "scans", "port_scan_mode IN ('fast','standard','thorough','custom')")

def downgrade() -> None:
    op.drop_constraint("ck_scans_port_scan_mode", "scans", type_="check")
    op.drop_column("scans", "custom_ports")
    op.drop_column("scans", "port_scan_mode")
