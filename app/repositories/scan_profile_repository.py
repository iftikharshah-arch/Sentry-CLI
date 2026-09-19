"""ScanProfile repository -- all `scan_profiles`/`profile_modules`/
`profile_settings` table access goes through here."""

import uuid

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.orm import selectinload

from app.models.scan_profile import ProfileModule, ProfileSettings, ScanProfile
from app.repositories.base import BaseRepository


class ScanProfileRepository(BaseRepository[ScanProfile]):
    model = ScanProfile

    def _eager_load(self, stmt):
        return stmt.options(selectinload(ScanProfile.modules), selectinload(ScanProfile.settings))

    async def get_by_id_eager(self, profile_id: uuid.UUID) -> ScanProfile | None:
        result = await self.session.execute(self._eager_load(select(ScanProfile).where(ScanProfile.id == profile_id)))
        return result.scalar_one_or_none()

    async def list_paginated(
        self,
        *,
        owner_id: uuid.UUID | None,
        page: int,
        page_size: int,
        sort_field: str,
        descending: bool,
        is_builtin: bool | None,
        search: str | None,
    ) -> tuple[list[ScanProfile], int]:
        """
        owner_id filters to "built-ins OR mine" (owner_id IS NULL OR
        owner_id = :owner_id) -- every user should see the built-in
        catalog plus their own custom profiles, matching how
        `GET /profiles` is meant to read per docs/SCAN_PROFILE_API_CONTRACT.md
        (built-ins aren't owner-scoped away from anyone).
        """
        conditions = []
        if owner_id is not None:
            conditions.append(or_(ScanProfile.owner_id.is_(None), ScanProfile.owner_id == owner_id))
        if is_builtin is not None:
            conditions.append(ScanProfile.is_builtin == is_builtin)
        if search:
            conditions.append(ScanProfile.name.ilike(f"%{search}%"))

        base = select(ScanProfile).where(*conditions) if conditions else select(ScanProfile)

        count_result = await self.session.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        sort_column = {"name": ScanProfile.name, "created_at": ScanProfile.created_at}[sort_field]
        order = sort_column.desc() if descending else sort_column.asc()

        stmt = self._eager_load(base.order_by(order).offset((page - 1) * page_size).limit(page_size))
        result = await self.session.execute(stmt)
        return list(result.scalars().unique().all()), total

    async def get_by_name_and_owner(self, name: str, owner_id: uuid.UUID | None) -> ScanProfile | None:
        result = await self.session.execute(
            select(ScanProfile).where(ScanProfile.name == name, ScanProfile.owner_id == owner_id)
        )
        return result.scalar_one_or_none()

    async def set_modules(self, profile: ScanProfile, module_keys: list[str]) -> None:
        # Do not access profile.modules here. A newly flushed profile has an
        # unloaded relationship, and async SQLAlchemy cannot perform the
        # resulting implicit lazy-load outside greenlet_spawn (MissingGreenlet).
        # An explicit async DELETE is safe for both new and existing profiles.
        await self.session.execute(
            delete(ProfileModule).where(ProfileModule.profile_id == profile.id)
        )
        for key in module_keys:
            self.session.add(ProfileModule(profile_id=profile.id, module_key=key, enabled=True))
        await self.session.flush()

    async def upsert_settings(
        self,
        profile: ScanProfile,
        *,
        port_scan_ports: list[int] | None,
        directory_wordlist: str | None,
        concurrency_override: int | None,
    ) -> ProfileSettings:
        result = await self.session.execute(
            select(ProfileSettings).where(ProfileSettings.profile_id == profile.id)
        )
        settings = result.scalar_one_or_none()
        if settings is None:
            settings = ProfileSettings(
                profile_id=profile.id,
                port_scan_ports=port_scan_ports,
                directory_wordlist=directory_wordlist,
                concurrency_override=concurrency_override,
            )
            self.session.add(settings)
        else:
            settings.port_scan_ports = port_scan_ports
            settings.directory_wordlist = directory_wordlist
            settings.concurrency_override = concurrency_override
        await self.session.flush()
        return settings

    async def usage_counts(self, owner_id: uuid.UUID | None, limit: int = 5) -> list[tuple[uuid.UUID, str, int]]:
        """
        For the "most_used_profiles" dashboard addition
        (docs/DASHBOARD_ADDITIONS_API_CONTRACT.md) -- counts Schedules
        per profile as a proxy for usage, since Scan itself has no
        profile_id column (the locked orchestrator doesn't snapshot
        which profile a scan used; see SCAN_PROFILE_API_CONTRACT.md's
        "Known limitations" on this exact gap). Returns
        (profile_id, profile_name, count) tuples, most-used first.

        owner_id=None means no ownership filter on the Schedules being
        counted -- matches every other dashboard field's scoping
        convention (org-wide for `view_all_scans` callers).
        """
        from app.models.schedule import Schedule  # local import: avoids a module-level cycle with schedule_repository

        conditions = [Schedule.profile_id == ScanProfile.id]
        if owner_id is not None:
            conditions.append(Schedule.owner_id == owner_id)

        result = await self.session.execute(
            select(ScanProfile.id, ScanProfile.name, func.count(Schedule.id).label("usage_count"))
            .join(Schedule, and_(*conditions))
            .group_by(ScanProfile.id, ScanProfile.name)
            .order_by(func.count(Schedule.id).desc())
            .limit(limit)
        )
        return [(row.id, row.name, row.usage_count) for row in result.all()]
