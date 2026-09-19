"""`scans` table — DATABASE_SCHEMA.md §3 "scans"."""

import uuid
from datetime import datetime

from sqlalchemy import (
    TIMESTAMP,
    UUID,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Numeric,
    SmallInteger,
    String,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.dialects.postgresql import JSONB

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin

# migration 0004_scan_lifecycle_controls added SCHEDULED and PAUSED --
# see that migration's docstring for the rationale (one-time scheduled
# scans, pause/resume). Both are non-terminal, transient states like
# PENDING/RUNNING, not new terminal outcomes.
_VALID_STATUSES = (
    "('PENDING','SCHEDULED','RUNNING','PAUSED',"
    "'COMPLETED','COMPLETED_WITH_ERRORS','CANCELLED','FAILED')"
)


class Scan(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(f"status IN {_VALID_STATUSES}", name="ck_scans_status"),
        CheckConstraint(
            "progress_percentage >= 0 AND progress_percentage <= 100",
            name="ck_scans_progress_percentage",
        ),
        Index("idx_scans_target_id", "target_id"),
        Index("idx_scans_status", "status"),
        Index("idx_scans_completed_at", "completed_at"),
        Index("idx_scans_created_at", "created_at"),
        Index("idx_scans_scheduled_at", "scheduled_at"),
    )

    target_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("targets.id"), nullable=False
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    port_scan_mode: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'standard'"))
    custom_ports: Mapped[list[int] | None] = mapped_column(JSONB, nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    progress_percentage: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("0")
    )
    current_module: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cancellation_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    # -- Pause/Resume (migration 0004) --
    # `pause_requested` is consumed by the orchestrator the next time it
    # reaches a between-modules checkpoint (same "checked between
    # modules only" rule as cancellation_requested) -- it then flips
    # status to PAUSED itself. Resuming, by contrast, is applied
    # directly by POST /scans/{id}/resume (there is no in-flight module
    # work to coordinate with once a scan is genuinely PAUSED), so it
    # flips status back to RUNNING immediately rather than requesting.
    pause_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    paused_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    # Accumulated across every pause/resume cycle for this scan, so
    # elapsed-time reporting (API_CONTRACTS.md scan-progress fields)
    # reflects active scanning time, not wall-clock time spent paused.
    total_paused_seconds: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("0")
    )
    # -- One-time Scheduled Scan (migration 0004) --
    # NULL means "run immediately" (the pre-existing, unchanged
    # behavior). When set, POST /scans defers orchestration until this
    # time instead of starting it right away -- see
    # app/api/v1/scans.py's _run_scheduled_scan.
    scheduled_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    overall_risk_score: Mapped[float | None] = mapped_column(Numeric(4, 1), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(
        TIMESTAMP(timezone=True), nullable=True
    )  # index added in migration 0003 -- Dashboard query patterns (see that migration's docstring)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )

    target: Mapped["Target"] = relationship(back_populates="scans")
    modules: Mapped[list["ScanModule"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    reports: Mapped[list["Report"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
