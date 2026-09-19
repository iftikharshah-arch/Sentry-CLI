"""`findings` table — DATABASE_SCHEMA.md §3 "findings"."""

import uuid
from datetime import datetime

from sqlalchemy import TIMESTAMP, UUID, Boolean, CheckConstraint, ForeignKey, Index, Numeric, String, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin

_VALID_SEVERITIES = "('info','low','medium','high','critical')"


class Finding(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(f"severity IN {_VALID_SEVERITIES}", name="ck_findings_severity"),
        Index("idx_findings_scan_id", "scan_id"),
        Index("idx_findings_severity", "severity"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    scan_module_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_modules.id", ondelete="CASCADE"), nullable=False
    )
    # Denormalized intentionally — see DATABASE_SCHEMA.md §4 normalization note.
    module_name: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Numeric(3, 1), nullable=True)
    confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    confidence: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'medium'"))
    verification_status: Mapped[str] = mapped_column(String(24), nullable=False, server_default=text("'likely'"))
    finding_type: Mapped[str] = mapped_column(String(32), nullable=False, server_default=text("'potential_vulnerability'"))
    manual_verification_required: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    detection_method: Mapped[str | None] = mapped_column(String(255), nullable=True)
    affected_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    parameter_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    request_evidence: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    response_evidence: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    root_cause_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )

    scan: Mapped["Scan"] = relationship(back_populates="findings")
    scan_module: Mapped["ScanModule"] = relationship(back_populates="findings")
    # Association Object pattern, not a plain secondary= many-to-many:
    # `confidence` (ADR-0013) lives on the finding_cves join row itself,
    # and a plain secondary= relationship only returns the target (CVE)
    # objects -- it cannot expose columns that live on the join table.
    # Iterate `finding.cve_links` (each a FindingCVE with `.cve` and
    # `.confidence`), not a hypothetical `finding.cves`.
    cve_links: Mapped[list["FindingCVE"]] = relationship(back_populates="finding")
