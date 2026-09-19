"""
`asset_history` -- append-only audit trail per docs/ASSET_API_CONTRACT.md.
Nothing POSTs to this table directly via the API; rows are written by
the Asset service as a side effect of other operations (create,
archive/restore, tag/group changes, note added). Read-only endpoint:
GET /assets/{id}/history.
"""

import uuid
from datetime import datetime

from sqlalchemy import TIMESTAMP, UUID, ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin

# Deliberately a plain String, not a CHECK-constrained enum: unlike
# Scan.status (a small, closed set the orchestrator depends on),
# history event_type is purely descriptive/append-only, and new event
# types (e.g. once Scheduling links a triggered scan) should be addable
# without a migration.
_KNOWN_EVENT_TYPES = (
    "created",
    "archived",
    "restored",
    "tag_added",
    "tag_removed",
    "group_added",
    "group_removed",
    "note_added",
    "updated",
)


class AssetHistory(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "asset_history"
    __table_args__ = (Index("idx_asset_history_asset_id_created_at", "asset_id", "created_at"),)

    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id"), nullable=False)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"))

    asset: Mapped["Asset"] = relationship(back_populates="history_entries")  # noqa: F821
