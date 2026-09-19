"""CVE bookmark repository -- all `cve_bookmarks` table access goes through here."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from app.models.cve import CVE, CVEBookmark
from app.repositories.base import BaseRepository


class CVEBookmarkRepository(BaseRepository[CVEBookmark]):
    model = CVEBookmark

    async def get_for_user_and_cve(self, user_id: uuid.UUID, cve_id: uuid.UUID) -> CVEBookmark | None:
        result = await self.session.execute(
            select(CVEBookmark).where(CVEBookmark.user_id == user_id, CVEBookmark.cve_id == cve_id)
        )
        return result.scalar_one_or_none()

    async def list_for_user_paginated(
        self, user_id: uuid.UUID, *, page: int, page_size: int, keyword: str | None = None
    ) -> tuple[list[CVEBookmark], int]:
        query = (
            select(CVEBookmark)
            .options(selectinload(CVEBookmark.cve))
            .where(CVEBookmark.user_id == user_id)
        )
        count_query = select(func.count()).select_from(CVEBookmark).where(CVEBookmark.user_id == user_id)

        if keyword:
            like = f"%{keyword}%"
            query = query.join(CVE).where((CVE.cve_id.ilike(like)) | (CVE.description.ilike(like)))
            count_query = count_query.join(CVE).where((CVE.cve_id.ilike(like)) | (CVE.description.ilike(like)))

        query = query.order_by(CVEBookmark.created_at.desc()).offset((page - 1) * page_size).limit(page_size)

        total = (await self.session.execute(count_query)).scalar_one()
        result = await self.session.execute(query)
        return list(result.scalars().all()), total
