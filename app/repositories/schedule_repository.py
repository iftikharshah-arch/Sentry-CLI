"""Schedule repository -- all `schedules` table access goes through here."""

import uuid
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from app.models.asset import Asset
from app.models.scan_profile import ScanProfile
from app.models.schedule import Schedule
from app.repositories.base import BaseRepository


class ScheduleRepository(BaseRepository[Schedule]):
    model = Schedule

    def _eager_load(self, stmt):
        return stmt.options(selectinload(Schedule.asset), selectinload(Schedule.profile))

    async def get_by_id_eager(self, schedule_id: uuid.UUID) -> Schedule | None:
        result = await self.session.execute(self._eager_load(select(Schedule).where(Schedule.id == schedule_id)))
        return result.scalar_one_or_none()

    async def list_paginated(
        self,
        *,
        owner_id: uuid.UUID | None,
        page: int,
        page_size: int,
        sort_field: str,
        descending: bool,
        status: str | None,
        asset_id: uuid.UUID | None,
    ) -> tuple[list[Schedule], int]:
        conditions = []
        if owner_id is not None:
            conditions.append(Schedule.owner_id == owner_id)
        if status is not None:
            conditions.append(Schedule.status == status)
        if asset_id is not None:
            conditions.append(Schedule.asset_id == asset_id)

        base = select(Schedule).where(*conditions) if conditions else select(Schedule)

        count_result = await self.session.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        sort_column = {"run_at": Schedule.run_at, "created_at": Schedule.created_at}[sort_field]
        order = sort_column.desc() if descending else sort_column.asc()

        stmt = self._eager_load(base.order_by(order).offset((page - 1) * page_size).limit(page_size))
        result = await self.session.execute(stmt)
        return list(result.scalars().unique().all()), total

    async def count_upcoming(self, owner_id: uuid.UUID | None, *, now: datetime) -> int:
        """owner_id=None means no ownership filter -- see
        AssetRepository.count_active's docstring for the same
        dashboard-wide scoping convention."""
        conditions = [Schedule.status == "active", Schedule.run_at > now]
        if owner_id is not None:
            conditions.append(Schedule.owner_id == owner_id)
        result = await self.session.execute(select(func.count()).select_from(Schedule).where(*conditions))
        return result.scalar_one()

    async def next_upcoming(self, owner_id: uuid.UUID | None, *, now: datetime) -> Schedule | None:
        conditions = [Schedule.status == "active", Schedule.run_at > now]
        if owner_id is not None:
            conditions.append(Schedule.owner_id == owner_id)
        result = await self.session.execute(
            self._eager_load(select(Schedule).where(*conditions).order_by(Schedule.run_at.asc()).limit(1))
        )
        return result.scalar_one_or_none()

    async def due_schedules(self, *, now: datetime, limit: int = 100) -> list[Schedule]:
        """For the background scheduler (Phase 2 "Background Scheduler"
        responsibility) -- not wired to a route, called from a periodic
        task. Included here so the repository layer is complete even
        though the scheduler loop itself is a separate piece of work."""
        result = await self.session.execute(
            self._eager_load(
                select(Schedule)
                .where(Schedule.status == "active", Schedule.run_at <= now)
                .order_by(Schedule.run_at.asc())
                .limit(limit)
            )
        )
        return list(result.scalars().unique().all())

    async def references_asset(self, asset_id: uuid.UUID) -> bool:
        result = await self.session.execute(
            select(func.count()).select_from(Schedule).where(Schedule.asset_id == asset_id, Schedule.status == "active")
        )
        return result.scalar_one() > 0

    async def references_profile(self, profile_id: uuid.UUID) -> list[uuid.UUID]:
        result = await self.session.execute(
            select(Schedule.id).where(Schedule.profile_id == profile_id, Schedule.status == "active")
        )
        return list(result.scalars().all())
