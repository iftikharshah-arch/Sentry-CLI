"""
`assets`, `asset_groups`, `asset_tags`, `asset_group_members`,
`asset_tag_links` -- new tables for the Asset Management backend
(Phase 2, Claude B ownership). Contract: docs/ASSET_API_CONTRACT.md
(also delivered separately to Claude C for frontend work).

Design note: `Asset` wraps exactly one `Target` (see `app/models/target.py`)
via a 1:1 `target_id` FK -- it's a new inventory-management layer on
top of the existing scan-target model, not a replacement. This keeps
the existing target/scan creation flow completely untouched.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    TIMESTAMP,
    UUID,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin

_VALID_ENVIRONMENTS = "('production', 'staging', 'development', 'test')"


class Asset(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("target_id", name="uq_assets_target_id"),
        CheckConstraint(f"environment IS NULL OR environment IN {_VALID_ENVIRONMENTS}", name="ck_assets_environment"),
        Index("idx_assets_owner_id", "owner_id"),
        Index("idx_assets_is_archived", "is_archived"),
    )

    target_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("targets.id"), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    owner_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    environment: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_favorite: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    # Follow-up (Claude E flagged, this round): favorites() previously
    # ordered by updated_at as a "most-recently-favorited" proxy, but
    # updated_at moves on ANY edit (rename, tag change, etc.), not just
    # favoriting -- editing an old favorite would incorrectly bump it
    # to the top, and un-favoriting/re-favoriting wouldn't move it at
    # all if no other field changed. Mirrors the existing
    # is_archived/archived_at pattern on this same model rather than
    # inventing a new convention.
    favorited_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    is_archived: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    archived_at: Mapped[datetime | None] = mapped_column(TIMESTAMP(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"))
    updated_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"), onupdate=text("now()")
    )

    target: Mapped["Target"] = relationship()  # noqa: F821 -- string ref, see app/models/target.py
    group_links: Mapped[list["AssetGroupMember"]] = relationship(back_populates="asset", cascade="all, delete-orphan")
    tag_links: Mapped[list["AssetTagLink"]] = relationship(back_populates="asset", cascade="all, delete-orphan")
    notes: Mapped[list["AssetNote"]] = relationship(back_populates="asset", cascade="all, delete-orphan")
    history_entries: Mapped[list["AssetHistory"]] = relationship(back_populates="asset", cascade="all, delete-orphan")


class AssetGroup(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "asset_groups"
    __table_args__ = (Index("idx_asset_groups_owner_id", "owner_id"),)

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"))

    asset_links: Mapped[list["AssetGroupMember"]] = relationship(back_populates="group", cascade="all, delete-orphan")


class AssetTag(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "asset_tags"
    __table_args__ = (UniqueConstraint("name", "owner_id", name="uq_asset_tags_name_owner"),)

    name: Mapped[str] = mapped_column(String(64), nullable=False)
    color: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # Per-owner uniqueness (not global): two different users independently
    # creating a "critical" tag shouldn't collide -- matches Asset/AssetGroup
    # both being owner-scoped resources throughout this module.
    owner_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)

    asset_links: Mapped[list["AssetTagLink"]] = relationship(back_populates="tag", cascade="all, delete-orphan")


class AssetGroupMember(Base):
    """Association object, not a bare `secondary=` table -- matches this
    codebase's existing convention (see app/models/cve.py's FindingCVE)."""

    __tablename__ = "asset_group_members"

    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id"), primary_key=True)
    group_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("asset_groups.id"), primary_key=True)

    asset: Mapped["Asset"] = relationship(back_populates="group_links")
    group: Mapped["AssetGroup"] = relationship(back_populates="asset_links")


class AssetTagLink(Base):
    __tablename__ = "asset_tag_links"

    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id"), primary_key=True)
    tag_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("asset_tags.id"), primary_key=True)

    asset: Mapped["Asset"] = relationship(back_populates="tag_links")
    tag: Mapped["AssetTag"] = relationship(back_populates="asset_links")
