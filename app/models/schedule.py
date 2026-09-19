"""
`schedules` -- new table for the Scheduling backend (Phase 2, Claude B
ownership). Contract: docs/SCHEDULING_API_CONTRACT.md.

Deliberately does NOT touch app/services/scan_manager/orchestrator.py
(locked, per docs/SCAN_MANAGER.md) -- a due Schedule calls the existing
scan-creation path exactly as a manual "Run Scan" click would. The
orchestrator has no awareness a schedule triggered it.
"""

import uuid
from datetime import datetime

from sqlalchemy import TIMESTAMP, UUID, CheckConstraint, ForeignKey, Index, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin

_VALID_RECURRENCE_TYPES = "('once', 'daily', 'weekly', 'monthly', 'custom')"
_VALID_STATUSES = "('active', 'paused', 'cancelled', 'completed')"


class Schedule(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "schedules"
    __table_args__ = (
        CheckConstraint(f"recurrence_type IN {_VALID_RECURRENCE_TYPES}", name="ck_schedules_recurrence_type"),
        CheckConstraint(f"status IN {_VALID_STATUSES}", name="ck_schedules_status"),
        CheckConstraint(
            "(recurrence_type = 'custom' AND cron_expression IS NOT NULL) "
            "OR (recurrence_type != 'custom' AND cron_expression IS NULL)",
            name="ck_schedules_cron_expression_matches_recurrence",
        ),
        Index("idx_schedules_owner_id", "owner_id"),
        Index("idx_schedules_status_run_at", "status", "run_at"),
        Index("idx_schedules_asset_id", "asset_id"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id"), nullable=False)
    profile_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_profiles.id"), nullable=True
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    recurrence_type: Mapped[str] = mapped_column(String(16), nullable=False)
    cron_expression: Mapped[str | None] = mapped_column(String(128), nullable=True)
    run_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'active'"))
    last_run_scan_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    last_run_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"))
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"), onupdate=text("now()")
    )

    asset: Mapped["Asset"] = relationship()  # noqa: F821
    profile: Mapped["ScanProfile | None"] = relationship()  # noqa: F821
