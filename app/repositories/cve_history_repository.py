"""
CVE history repository -- all `cve_view_history` / `cve_search_queries`
table access goes through here.
"""

import uuid

from sqlalchemy import desc, func, select
from sqlalchemy.orm import selectinload

from app.models.cve import CVE, CVESearchQuery, CVEViewHistory
from app.repositories.base import BaseRepository

# Service-layer cap (§ "Pruned at the service/query layer", migration
# 0007's docstring) -- no retention job exists in this codebase, so
# history simply isn't queried past this depth rather than being
# actively deleted. Rows beyond this are harmless dead weight, not a
# correctness problem, until a real retention job exists.
_MAX_HISTORY_ROWS_RETURNED = 200


class CVEViewHistoryRepository(BaseRepository[CVEViewHistory]):
    model = CVEViewHistory

    async def record_view(self, user_id: uuid.UUID, cve_id: uuid.UUID) -> CVEViewHistory:
        return await self.add(CVEViewHistory(user_id=user_id, cve_id=cve_id))

    async def list_recent_for_user(self, user_id: uuid.UUID, *, limit: int = 20) -> list[CVE]:
        """Distinct CVEs, most-recently-viewed first."""
        query = (
            select(CVE)
            .join(CVEViewHistory, CVEViewHistory.cve_id == CVE.id)
            .where(CVEViewHistory.user_id == user_id)
            .group_by(CVE.id)
            .order_by(desc(func.max(CVEViewHistory.viewed_at)))
            .limit(limit)
        )
        result = await self.session.execute(query)
        return list(result.scalars().all())

    async def most_frequently_viewed_for_user(self, user_id: uuid.UUID, *, limit: int = 10) -> list[tuple[CVE, int]]:
        query = (
            select(CVE, func.count(CVEViewHistory.id).label("view_count"))
            .join(CVEViewHistory, CVEViewHistory.cve_id == CVE.id)
            .where(CVEViewHistory.user_id == user_id)
            .group_by(CVE.id)
            .order_by(desc("view_count"))
            .limit(limit)
        )
        result = await self.session.execute(query)
        return [(row[0], row[1]) for row in result.all()]


class CVESearchHistoryRepository(BaseRepository[CVESearchQuery]):
    model = CVESearchQuery

    async def record_search(
        self, user_id: uuid.UUID, *, query_text: str | None, filters: dict | None
    ) -> CVESearchQuery:
        return await self.add(CVESearchQuery(user_id=user_id, query_text=query_text, filters=filters))

    async def list_recent_for_user(self, user_id: uuid.UUID, *, limit: int = 20) -> list[CVESearchQuery]:
        query = (
            select(CVESearchQuery)
            .where(CVESearchQuery.user_id == user_id)
            .order_by(CVESearchQuery.created_at.desc())
            .limit(min(limit, _MAX_HISTORY_ROWS_RETURNED))
        )
        result = await self.session.execute(query)
        return list(result.scalars().all())
