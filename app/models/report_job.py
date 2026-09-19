"""Durable report-generation job state."""
import uuid
from datetime import datetime

from sqlalchemy import TIMESTAMP, UUID, CheckConstraint, ForeignKey, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class ReportJob(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "report_jobs"
    __table_args__ = (
        UniqueConstraint("scan_id", "format", name="uq_report_jobs_scan_format"),
        CheckConstraint("format IN ('pdf','json')", name="ck_report_jobs_format"),
        CheckConstraint("status IN ('queued','running','ready','failed')", name="ck_report_jobs_status"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    format: Mapped[str] = mapped_column(String(8), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'queued'"))
    generated_by: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    claimed_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"))
    updated_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"))
