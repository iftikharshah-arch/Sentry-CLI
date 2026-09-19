"""
CVE repository -- all `cves` table access goes through here.

Backs CVE_CORRELATION.md section 8's cache policy: cached indefinitely
by cve_id, refreshed if fetched_at is older than 7 days.

CVE Knowledge Center additions (Claude D, migration 0007) below
`upsert`: `search` queries the local cache only (see
app/services/cve_knowledge/service.py's docstring for why live NVD
search results are opportunistically upserted here rather than this
repository doing any live fetching itself -- repositories don't call
external services, only the DB, per ARCHITECTURE.md §1).
"""

import uuid
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import func, or_, select

from app.models.cve import CVE
from app.repositories.base import BaseRepository

CACHE_FRESHNESS_DAYS = 7


class CVERepository(BaseRepository[CVE]):
    model = CVE

    async def get_by_cve_id(self, cve_id: str) -> CVE | None:
        result = await self.session.execute(select(CVE).where(CVE.cve_id == cve_id))
        return result.scalar_one_or_none()

    @staticmethod
    def is_fresh(cve: CVE) -> bool:
        cutoff = datetime.now(timezone.utc) - timedelta(days=CACHE_FRESHNESS_DAYS)
        fetched_at = cve.fetched_at
        if fetched_at.tzinfo is None:
            fetched_at = fetched_at.replace(tzinfo=timezone.utc)
        return fetched_at >= cutoff

    async def upsert(
        self,
        *,
        cve_id: str,
        description: str,
        cvss_score: float | None,
        cvss_vector: str | None,
        source: str,
        published_date,
        raw_data: dict,
        # --- Knowledge Center fields (all optional, keyword-only, so
        # every existing caller -- CVECorrelator -- is unaffected) ---
        cwe_ids: list[str] | None = None,
        vendor: str | None = None,
        product: str | None = None,
        cvss_submetrics: dict[str, str | None] | None = None,
        epss_score: float | None = None,
        epss_percentile: float | None = None,
        references: list[dict] | None = None,
        last_modified_date: date | None = None,
    ) -> CVE:
        existing = await self.get_by_cve_id(cve_id)
        now = datetime.now(timezone.utc)
        submetrics = cvss_submetrics or {}

        if existing is not None:
            existing.description = description
            existing.cvss_score = cvss_score
            existing.cvss_vector = cvss_vector
            existing.source = source
            existing.published_date = published_date
            existing.raw_data = raw_data
            existing.fetched_at = now
            if cwe_ids is not None:
                existing.cwe_ids = cwe_ids
            if vendor is not None:
                existing.vendor = vendor
            if product is not None:
                existing.product = product
            if cvss_submetrics is not None:
                existing.attack_vector = submetrics.get("attack_vector")
                existing.attack_complexity = submetrics.get("attack_complexity")
                existing.privileges_required = submetrics.get("privileges_required")
                existing.user_interaction = submetrics.get("user_interaction")
                existing.scope = submetrics.get("scope")
                existing.confidentiality_impact = submetrics.get("confidentiality_impact")
                existing.integrity_impact = submetrics.get("integrity_impact")
                existing.availability_impact = submetrics.get("availability_impact")
            if epss_score is not None:
                existing.epss_score = epss_score
            if epss_percentile is not None:
                existing.epss_percentile = epss_percentile
            if references is not None:
                existing.references = references
            if last_modified_date is not None:
                existing.last_modified_date = last_modified_date
            await self.session.flush()
            return existing

        return await self.add(
            CVE(
                cve_id=cve_id,
                description=description,
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,
                source=source,
                published_date=published_date,
                raw_data=raw_data,
                fetched_at=now,
                cwe_ids=cwe_ids,
                vendor=vendor,
                product=product,
                attack_vector=submetrics.get("attack_vector"),
                attack_complexity=submetrics.get("attack_complexity"),
                privileges_required=submetrics.get("privileges_required"),
                user_interaction=submetrics.get("user_interaction"),
                scope=submetrics.get("scope"),
                confidentiality_impact=submetrics.get("confidentiality_impact"),
                integrity_impact=submetrics.get("integrity_impact"),
                availability_impact=submetrics.get("availability_impact"),
                epss_score=epss_score,
                epss_percentile=epss_percentile,
                references=references,
                last_modified_date=last_modified_date,
            )
        )

    async def search_local_cache(
        self,
        *,
        keyword: str | None = None,
        severity_min: float | None = None,
        severity_max: float | None = None,
        year: int | None = None,
        page: int,
        page_size: int,
    ) -> tuple[list[CVE], int]:
        """
        Searches only what this deployment has already cached (via
        prior scans or prior Knowledge Center lookups) -- see
        docs/CVE_KNOWLEDGE_CENTER.md for why this is a deliberate,
        disclosed limitation rather than a full NVD mirror. Used for
        "search my bookmarks/history" style local-only queries;
        general CVE search goes through NVDClient.search (live)
        instead, see app/services/cve_knowledge/service.py.
        """
        query = select(CVE)
        count_query = select(func.count()).select_from(CVE)

        if keyword:
            like = f"%{keyword}%"
            condition = or_(CVE.cve_id.ilike(like), CVE.description.ilike(like))
            query = query.where(condition)
            count_query = count_query.where(condition)
        if severity_min is not None:
            query = query.where(CVE.cvss_score >= severity_min)
            count_query = count_query.where(CVE.cvss_score >= severity_min)
        if severity_max is not None:
            query = query.where(CVE.cvss_score <= severity_max)
            count_query = count_query.where(CVE.cvss_score <= severity_max)
        if year is not None:
            query = query.where(func.extract("year", CVE.published_date) == year)
            count_query = count_query.where(func.extract("year", CVE.published_date) == year)

        query = query.order_by(CVE.published_date.desc()).offset((page - 1) * page_size).limit(page_size)

        total = (await self.session.execute(count_query)).scalar_one()
        result = await self.session.execute(query)
        return list(result.scalars().all()), total

    async def list_by_ids(self, ids: list[uuid.UUID]) -> list[CVE]:
        """For CVE comparison / bulk lookups by internal id."""
        if not ids:
            return []
        result = await self.session.execute(select(CVE).where(CVE.id.in_(ids)))
        return list(result.scalars().all())

    async def analytics_counts(self) -> dict:
        """
        Aggregate over the local cache only -- see CVEAnalyticsResponse's
        docstring (app/schemas/cve_knowledge.py) for why this is
        explicitly not a full-NVD statistic.
        """
        total = (await self.session.execute(select(func.count()).select_from(CVE))).scalar_one()

        async def _count_in_range(low: float, high: float | None) -> int:
            q = select(func.count()).select_from(CVE).where(CVE.cvss_score >= low)
            if high is not None:
                q = q.where(CVE.cvss_score < high)
            return (await self.session.execute(q)).scalar_one()

        return {
            "total_cached": total,
            "critical_count": await _count_in_range(9.0, None),
            "high_count": await _count_in_range(7.0, 9.0),
            "medium_count": await _count_in_range(4.0, 7.0),
            "low_count": await _count_in_range(0.1, 4.0),
        }

    async def list_recently_published(self, *, limit: int = 10) -> list[CVE]:
        query = (
            select(CVE)
            .where(CVE.published_date.is_not(None))
            .order_by(CVE.published_date.desc())
            .limit(limit)
        )
        return list((await self.session.execute(query)).scalars().all())

    async def list_recently_updated(self, *, limit: int = 10) -> list[CVE]:
        query = (
            select(CVE)
            .where(CVE.last_modified_date.is_not(None))
            .order_by(CVE.last_modified_date.desc())
            .limit(limit)
        )
        return list((await self.session.execute(query)).scalars().all())
