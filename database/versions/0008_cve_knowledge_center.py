"""0007_cve_knowledge_center

CVE Knowledge Center (Claude D, this pass). Extends the existing
`cves` table rather than creating a parallel CVE store -- CVERepository's
7-day-freshness upsert cache (CVE_CORRELATION.md §8) is reused as-is;
this migration only adds columns that cache didn't need for its
original scan-time-correlation purpose but the Knowledge Center's
browse/filter/detail views do (CWE, CVSS sub-metrics, EPSS, exploit
availability, references, last-modified date). No new CVE storage
table -- see docs/CVE_KNOWLEDGE_CENTER.md for why.

New tables are genuinely new concepts with no existing home:
`cve_bookmarks` (per-user saved CVEs), `cve_view_history` (per-user
recently-viewed, capped/pruned at the service layer -- not enforced
here), `cve_search_queries` (per-user recent searches).

Revision ID: 0008_cve_knowledge_center
Revises: 0007_asset_mgmt_scheduling

Renumbered by Claude E (integration): this migration was authored as
"0007" against baseline v5, in parallel with Claude B's
0007_asset_mgmt_scheduling (also authored against
v5/v6). Both independently claimed down_revision="0006", which is a
true Alembic multi-head conflict, not a false positive -- neither
migration's upgrade()/downgrade() touches the other's tables, so
renumbering to run after 0007 is a safe, purely-sequential fix with
no content change below.
Create Date: 2026-08-01
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008_cve_knowledge_center"
down_revision: str | None = "0007_asset_mgmt_scheduling"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # --- cves: additive columns only, all nullable (existing scan-time
    # rows never populated these -- backfilled opportunistically the
    # next time each CVE is viewed/searched in the Knowledge Center,
    # not by this migration) ---
    op.add_column("cves", sa.Column("cwe_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=True))
    op.add_column("cves", sa.Column("vendor", sa.String(length=128), nullable=True))
    op.add_column("cves", sa.Column("product", sa.String(length=128), nullable=True))
    op.add_column("cves", sa.Column("attack_vector", sa.String(length=32), nullable=True))
    op.add_column("cves", sa.Column("attack_complexity", sa.String(length=16), nullable=True))
    op.add_column("cves", sa.Column("privileges_required", sa.String(length=16), nullable=True))
    op.add_column("cves", sa.Column("user_interaction", sa.String(length=16), nullable=True))
    op.add_column("cves", sa.Column("scope", sa.String(length=16), nullable=True))
    op.add_column("cves", sa.Column("confidentiality_impact", sa.String(length=16), nullable=True))
    op.add_column("cves", sa.Column("integrity_impact", sa.String(length=16), nullable=True))
    op.add_column("cves", sa.Column("availability_impact", sa.String(length=16), nullable=True))
    op.add_column("cves", sa.Column("epss_score", sa.Numeric(5, 4), nullable=True))
    op.add_column("cves", sa.Column("epss_percentile", sa.Numeric(5, 4), nullable=True))
    op.add_column("cves", sa.Column("exploit_available", sa.Boolean(), nullable=True))
    op.add_column(
        "cves", sa.Column("references", postgresql.JSONB(astext_type=sa.Text()), nullable=True)
    )
    op.add_column("cves", sa.Column("last_modified_date", sa.DATE(), nullable=True))

    op.create_index("idx_cves_vendor", "cves", ["vendor"])
    op.create_index("idx_cves_product", "cves", ["product"])
    op.create_index("idx_cves_cvss_score", "cves", ["cvss_score"])
    op.create_index("idx_cves_published_date", "cves", ["published_date"])

    # --- cve_bookmarks ---
    op.create_table(
        "cve_bookmarks",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("cve_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("cves.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("user_id", "cve_id", name="uq_cve_bookmarks_user_cve"),
    )
    op.create_index("idx_cve_bookmarks_user_id", "cve_bookmarks", ["user_id"])

    # --- cve_view_history ---
    # One row per view (not upserted) -- "most frequently viewed" (brief
    # §7) needs a count over time, which a single upserted "last viewed"
    # row can't produce. Pruning old rows is a service-layer concern
    # (query LIMIT, not a retention job -- no existing retention-job
    # infra in this codebase to hook into; flagged in the design doc).
    op.create_table(
        "cve_view_history",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("cve_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("cves.id", ondelete="CASCADE"), nullable=False),
        sa.Column("viewed_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("idx_cve_view_history_user_id", "cve_view_history", ["user_id"])
    op.create_index("idx_cve_view_history_cve_id", "cve_view_history", ["cve_id"])

    # --- cve_search_queries ---
    op.create_table(
        "cve_search_queries",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("query_text", sa.String(length=512), nullable=True),
        sa.Column("filters", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_index("idx_cve_search_queries_user_id", "cve_search_queries", ["user_id"])


def downgrade() -> None:
    op.drop_table("cve_search_queries")
    op.drop_table("cve_view_history")
    op.drop_table("cve_bookmarks")

    op.drop_index("idx_cves_published_date", table_name="cves")
    op.drop_index("idx_cves_cvss_score", table_name="cves")
    op.drop_index("idx_cves_product", table_name="cves")
    op.drop_index("idx_cves_vendor", table_name="cves")

    for col in (
        "last_modified_date",
        "references",
        "exploit_available",
        "epss_percentile",
        "epss_score",
        "availability_impact",
        "integrity_impact",
        "confidentiality_impact",
        "scope",
        "user_interaction",
        "privileges_required",
        "attack_complexity",
        "attack_vector",
        "product",
        "vendor",
        "cwe_ids",
    ):
        op.drop_column("cves", col)
