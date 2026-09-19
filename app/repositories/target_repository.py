"""Target repository -- all `targets` table access goes through here."""

import uuid

from sqlalchemy import func, select

from app.models.target import Target
from app.repositories.base import BaseRepository


class TargetRepository(BaseRepository[Target]):
    model = Target

    async def get_by_value_and_type(
        self, value: str, target_type: str, *, created_by: uuid.UUID | None = None
    ) -> Target | None:
        query = select(Target).where(Target.value == value, Target.target_type == target_type)
        if created_by is not None:
            query = query.where(Target.created_by == created_by)
        result = await self.session.execute(
            query
        )
        return result.scalar_one_or_none()

    async def list_paginated(
        self, *, page: int, page_size: int, created_by: uuid.UUID | None = None
    ) -> tuple[list[Target], int]:
        conditions = [Target.created_by == created_by] if created_by is not None else []
        count_result = await self.session.execute(
            select(func.count()).select_from(Target).where(*conditions)
        )
        total = count_result.scalar_one()

        result = await self.session.execute(
            select(Target).where(*conditions)
            .order_by(Target.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        return list(result.scalars().all()), total
