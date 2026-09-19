"""0013_finding_confidence_model

Adds structured evidence-quality and classification fields to findings.

Revision ID: 0013_finding_confidence_model
Revises: 0012_notification_preferences
Create Date: 2026-08-07
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision: str = "0013_finding_confidence_model"
down_revision: str | None = "0012_notification_preferences"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("confidence", sa.String(16), nullable=False, server_default="medium"))
    op.add_column("findings", sa.Column("verification_status", sa.String(24), nullable=False, server_default="likely"))
    op.add_column("findings", sa.Column("finding_type", sa.String(32), nullable=False, server_default="potential_vulnerability"))
    op.add_column("findings", sa.Column("manual_verification_required", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column("findings", sa.Column("detection_method", sa.String(255), nullable=True))
    op.add_column("findings", sa.Column("affected_url", sa.Text(), nullable=True))
    op.add_column("findings", sa.Column("parameter_name", sa.String(255), nullable=True))
    op.add_column("findings", sa.Column("request_evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=True))
    op.add_column("findings", sa.Column("response_evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=True))
    op.add_column("findings", sa.Column("root_cause_key", sa.String(255), nullable=True))

    op.create_check_constraint(
        "ck_findings_confidence", "findings", "confidence IN ('high','medium','low')"
    )
    op.create_check_constraint(
        "ck_findings_verification_status",
        "findings",
        "verification_status IN ('confirmed','likely','possible','unverified','informational')",
    )
    op.create_check_constraint(
        "ck_findings_finding_type",
        "findings",
        "finding_type IN ('vulnerability','potential_vulnerability','configuration','best_practice','observation','informational','technology')",
    )
    op.create_index("idx_findings_verification_status", "findings", ["verification_status"])
    op.create_index("idx_findings_finding_type", "findings", ["finding_type"])
    op.create_index("idx_findings_root_cause_key", "findings", ["root_cause_key"])

    # Conservative backfill. Existing rows predate structured verification and
    # must not silently inherit "confirmed" from the legacy boolean column.
    op.execute(
        """
        UPDATE findings
        SET confidence = 'low',
            verification_status = 'informational',
            finding_type = 'informational',
            manual_verification_required = false
        WHERE severity = 'info'
        """
    )
    op.execute(
        """
        UPDATE findings
        SET confidence = 'low',
            verification_status = 'possible',
            finding_type = 'potential_vulnerability',
            manual_verification_required = true
        WHERE category IN ('sqli_indicator', 'xss_indicator', 'exposed_sensitive_file')
        """
    )
    op.execute(
        """
        UPDATE findings
        SET confidence = 'medium',
            verification_status = 'likely',
            finding_type = 'configuration',
            manual_verification_required = true
        WHERE category IN (
            'missing_security_header', 'security_header_best_practice',
            'clickjacking_risk', 'clickjacking_protection_missing',
            'weak_content_security_policy', 'insecure_cookie_flags',
            'permissive_cors_policy', 'cors_invalid_wildcard_credentials',
            'missing_spf', 'missing_dmarc', 'weak_dmarc_policy'
        )
        """
    )


def downgrade() -> None:
    op.drop_index("idx_findings_root_cause_key", table_name="findings")
    op.drop_index("idx_findings_finding_type", table_name="findings")
    op.drop_index("idx_findings_verification_status", table_name="findings")
    op.drop_constraint("ck_findings_finding_type", "findings", type_="check")
    op.drop_constraint("ck_findings_verification_status", "findings", type_="check")
    op.drop_constraint("ck_findings_confidence", "findings", type_="check")
    for column in (
        "root_cause_key", "response_evidence", "request_evidence", "parameter_name",
        "affected_url", "detection_method", "manual_verification_required",
        "finding_type", "verification_status", "confidence",
    ):
        op.drop_column("findings", column)
