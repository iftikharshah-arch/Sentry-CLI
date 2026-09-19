"""`cves` and `finding_cves` — DATABASE_SCHEMA.md §3. CVE Knowledge
Center additions (Claude D, migration 0007) below the original two
classes -- see that migration's docstring for why these extend `cves`
rather than creating a parallel store."""

import uuid
from datetime import date, datetime

from sqlalchemy import (
    DATE,
    JSON,
    TIMESTAMP,
    UUID,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models._mixins import UUIDPrimaryKeyMixin

_VALID_SOURCES = "('NVD','CIRCL')"


class CVE(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "cves"
    __table_args__ = (
        CheckConstraint(f"source IN {_VALID_SOURCES}", name="ck_cves_source"),
        Index("idx_cves_cve_id", "cve_id", unique=True),
        Index("idx_cves_vendor", "vendor"),
        Index("idx_cves_product", "product"),
        Index("idx_cves_cvss_score", "cvss_score"),
        Index("idx_cves_published_date", "published_date"),
    )

    cve_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Numeric(3, 1), nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    published_date: Mapped[date | None] = mapped_column(DATE, nullable=True)
    raw_data: Mapped[dict | None] = mapped_column(JSONB().with_variant(JSON, "sqlite"), nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )

    # --- Knowledge Center fields (migration 0007) ---
    # All nullable: rows persisted by the scan-time correlator (Path
    # A/B/C, CVE_CORRELATION.md) never populate these -- only
    # get_or_fetch_detail (app/services/cve_knowledge/service.py)
    # does, backfilling on first Knowledge Center view/search of a
    # given CVE regardless of how it originally entered this table.
    cwe_ids: Mapped[list[str] | None] = mapped_column(
        JSONB().with_variant(JSON, "sqlite"), nullable=True
    )
    vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    product: Mapped[str | None] = mapped_column(String(128), nullable=True)
    attack_vector: Mapped[str | None] = mapped_column(String(32), nullable=True)
    attack_complexity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    privileges_required: Mapped[str | None] = mapped_column(String(16), nullable=True)
    user_interaction: Mapped[str | None] = mapped_column(String(16), nullable=True)
    scope: Mapped[str | None] = mapped_column(String(16), nullable=True)
    confidentiality_impact: Mapped[str | None] = mapped_column(String(16), nullable=True)
    integrity_impact: Mapped[str | None] = mapped_column(String(16), nullable=True)
    availability_impact: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # EPSS (FIRST.org) is a separate scoring system from CVSS -- not
    # part of the NVD payload at all, fetched via a dedicated client
    # (app/services/cve_intelligence/epss_client.py). Both nullable
    # (and distinct from "0"): NULL means "not fetched/unavailable",
    # not "scored zero."
    epss_score: Mapped[float | None] = mapped_column(Numeric(5, 4), nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Numeric(5, 4), nullable=True)
    # NULL, not False, until a real signal exists -- there is no
    # exploit-intelligence source wired up in this pass (see
    # docs/CVE_KNOWLEDGE_CENTER.md "Known Limitations"); this column
    # exists so the schema doesn't need another migration once one is.
    exploit_available: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    references: Mapped[list[dict] | None] = mapped_column(
        JSONB().with_variant(JSON, "sqlite"), nullable=True
    )
    last_modified_date: Mapped[date | None] = mapped_column(DATE, nullable=True)

    cve_links: Mapped[list["FindingCVE"]] = relationship(back_populates="cve")
    bookmarks: Mapped[list["CVEBookmark"]] = relationship(back_populates="cve")


class FindingCVE(Base):
    """
    Join table — composite PK per DATABASE_SCHEMA.md §3 finding_cves.

    `confidence` added per ADR-0013 / DATABASE_SCHEMA.md v1.0.2 /
    CVE_CORRELATION.md §5. Added via migration 0002 (0001_initial_schema
    predates this ADR) -- see that migration file for the ALTER TABLE.

    Modeled as an Association Object (not a plain secondary= table)
    specifically because `confidence` needs to be reachable when
    traversing from either side -- see Finding.cve_links / CVE.cve_links.
    """

    __tablename__ = "finding_cves"
    __table_args__ = (
        CheckConstraint("confidence IN ('HIGH','MEDIUM','LOW')", name="ck_finding_cves_confidence"),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    cve_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("cves.id", ondelete="CASCADE"), primary_key=True
    )
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)

    finding: Mapped["Finding"] = relationship(back_populates="cve_links")
    cve: Mapped["CVE"] = relationship(back_populates="cve_links")


class CVEBookmark(UUIDPrimaryKeyMixin, Base):
    """`cve_bookmarks` — migration 0007. Per-user saved CVEs."""

    __tablename__ = "cve_bookmarks"
    __table_args__ = (
        UniqueConstraint("user_id", "cve_id", name="uq_cve_bookmarks_user_cve"),
        Index("idx_cve_bookmarks_user_id", "user_id"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    cve_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("cves.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )

    cve: Mapped["CVE"] = relationship(back_populates="bookmarks")


class CVEViewHistory(UUIDPrimaryKeyMixin, Base):
    """
    `cve_view_history` — migration 0007. One row per view, not
    upserted (see that migration's docstring for why "most frequently
    viewed" needs this). Pruned at the service/query layer (most
    recent N per user), not by a retention job -- this codebase has
    no existing retention-job infrastructure to hook into.
    """

    __tablename__ = "cve_view_history"
    __table_args__ = (
        Index("idx_cve_view_history_user_id", "user_id"),
        Index("idx_cve_view_history_cve_id", "cve_id"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    cve_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("cves.id", ondelete="CASCADE"), nullable=False
    )
    viewed_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )


class CVESearchQuery(UUIDPrimaryKeyMixin, Base):
    """`cve_search_queries` — migration 0007. Per-user recent-searches history."""

    __tablename__ = "cve_search_queries"
    __table_args__ = (Index("idx_cve_search_queries_user_id", "user_id"),)

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    query_text: Mapped[str | None] = mapped_column(String(512), nullable=True)
    filters: Mapped[dict | None] = mapped_column(JSONB().with_variant(JSON, "sqlite"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        TIMESTAMP(timezone=True), nullable=False, server_default=text("now()")
    )
