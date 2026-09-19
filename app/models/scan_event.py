"""Persisted live-scan events used for reconnect and restart replay."""
import uuid
from datetime import datetime

from sqlalchemy import TIMESTAMP, UUID, BigInteger, ForeignKey, Index, JSON, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class ScanEvent(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "scan_events"
    __table_args__ = (
        UniqueConstraint("scan_id", "sequence", name="uq_scan_events_scan_sequence"),
        Index("ix_scan_events_scan_sequence", "scan_id", "sequence"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"))
