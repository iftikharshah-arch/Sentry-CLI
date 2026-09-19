"""`asset_notes` -- see docs/ASSET_API_CONTRACT.md."""

import uuid
from datetime import datetime

from sqlalchemy import TIMESTAMP, UUID, ForeignKey, Index, Text, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin


class AssetNote(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "asset_notes"
    __table_args__ = (Index("idx_asset_notes_asset_id", "asset_id"),)

    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id"), nullable=False)
    author_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"))

    asset: Mapped["Asset"] = relationship(back_populates="notes")  # noqa: F821
    author: Mapped["User"] = relationship()  # noqa: F821 -- eager-loaded where author_username is needed in responses
