"""`scan_modules` table — DATABASE_SCHEMA.md §3 "scan_modules"."""

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    TIMESTAMP,
    UUID,
    CheckConstraint,
    ForeignKey,
    Index,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin

_VALID_STATUSES = "('PENDING','RUNNING','COMPLETED','FAILED','SKIPPED')"


class ScanModule(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "scan_modules"
    __table_args__ = (
        UniqueConstraint("scan_id", "module_name", name="uq_scan_modules_scan_id_module_name"),
        CheckConstraint(f"status IN {_VALID_STATUSES}", name="ck_scan_modules_status"),
        Index("idx_scan_modules_scan_id", "scan_id"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    module_name: Mapped[str] = mapped_column(String(64), nullable=False)
    order_index: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    raw_data: Mapped[dict | None] = mapped_column(JSONB().with_variant(JSON, "sqlite"), nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)

    scan: Mapped["Scan"] = relationship(back_populates="modules")
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan_module")
