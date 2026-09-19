"""`targets` table — DATABASE_SCHEMA.md §3 "targets"."""

import uuid
from datetime import datetime

from sqlalchemy import TIMESTAMP, UUID, CheckConstraint, ForeignKey, Index, String, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class Target(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint(
            "created_by", "value", "target_type", name="uq_targets_owner_value_type"
        ),
        CheckConstraint("target_type IN ('domain', 'ip')", name="ck_targets_target_type"),
        Index("idx_targets_value", "value"),
    )

    value: Mapped[str] = mapped_column(String(255), nullable=False)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )

    scans: Mapped[list["Scan"]] = relationship(back_populates="target")
