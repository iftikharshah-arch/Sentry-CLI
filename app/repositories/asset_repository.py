"""Asset repository -- all `assets`/`asset_groups`/`asset_tags`/notes/
history table access goes through here, per ARCHITECTURE.md §1
(repositories are the only layer that touches SQLAlchemy directly)."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, or_, select
from sqlalchemy.orm import selectinload

from app.models.asset import Asset, AssetGroup, AssetGroupMember, AssetTag, AssetTagLink
from app.models.asset_history import AssetHistory
from app.models.asset_note import AssetNote
from app.models.target import Target
from app.repositories.base import BaseRepository


class AssetRepository(BaseRepository[Asset]):
    model = Asset

    def _eager_load(self, stmt):
        return stmt.options(
            selectinload(Asset.target),
            selectinload(Asset.tag_links).selectinload(AssetTagLink.tag),
            selectinload(Asset.group_links).selectinload(AssetGroupMember.group),
        )

    async def get_by_id_eager(self, asset_id: uuid.UUID) -> Asset | None:
        result = await self.session.execute(self._eager_load(select(Asset).where(Asset.id == asset_id)))
        return result.scalar_one_or_none()

    async def get_by_target_id(self, target_id: uuid.UUID) -> Asset | None:
        result = await self.session.execute(select(Asset).where(Asset.target_id == target_id))
        return result.scalar_one_or_none()

    async def list_paginated(
        self,
        *,
        owner_id: uuid.UUID | None,
        page: int,
        page_size: int,
        sort_field: str,
        descending: bool,
        environment: str | None,
        group_id: uuid.UUID | None,
        tag_id: uuid.UUID | None,
        is_favorite: bool | None,
        is_archived: bool,
        search: str | None,
    ) -> tuple[list[Asset], int]:
        """
        `owner_id=None` means "no ownership filter" -- the caller
        (route layer) resolves that from `Permission.VIEW_ALL_ASSETS`
        (see app/api/v1/assets.py's `_can_view_all_assets`).
        """
        conditions = [Asset.is_archived == is_archived]
        if owner_id is not None:
            conditions.append(Asset.owner_id == owner_id)
        if environment is not None:
            conditions.append(Asset.environment == environment)
        if is_favorite is not None:
            conditions.append(Asset.is_favorite == is_favorite)
        if search:
            like = f"%{search}%"
            conditions.append(or_(Asset.name.ilike(like), Target.value.ilike(like)))

        base = select(Asset).join(Target, Asset.target_id == Target.id).where(*conditions)
        if group_id is not None:
            base = base.join(AssetGroupMember, AssetGroupMember.asset_id == Asset.id).where(
                AssetGroupMember.group_id == group_id
            )
        if tag_id is not None:
            base = base.join(AssetTagLink, AssetTagLink.asset_id == Asset.id).where(AssetTagLink.tag_id == tag_id)

        count_result = await self.session.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        sort_column = {"name": Asset.name, "created_at": Asset.created_at}[sort_field]
        order = sort_column.desc() if descending else sort_column.asc()

        stmt = self._eager_load(base.order_by(order).offset((page - 1) * page_size).limit(page_size))
        result = await self.session.execute(stmt)
        return list(result.scalars().unique().all()), total

    async def set_groups(self, asset: Asset, group_ids: list[uuid.UUID]) -> None:
        for link in list(asset.group_links):
            await self.session.delete(link)
        for group_id in group_ids:
            self.session.add(AssetGroupMember(asset_id=asset.id, group_id=group_id))
        await self.session.flush()

    async def set_tags(self, asset: Asset, tag_ids: list[uuid.UUID]) -> None:
        for link in list(asset.tag_links):
            await self.session.delete(link)
        for tag_id in tag_ids:
            self.session.add(AssetTagLink(asset_id=asset.id, tag_id=tag_id))
        await self.session.flush()

    async def add_note(self, *, asset_id: uuid.UUID, author_id: uuid.UUID, body: str) -> AssetNote:
        note = AssetNote(asset_id=asset_id, author_id=author_id, body=body)
        self.session.add(note)
        await self.session.flush()
        return note

    async def list_notes_paginated(
        self, *, asset_id: uuid.UUID, page: int, page_size: int
    ) -> tuple[list[AssetNote], int]:
        count_result = await self.session.execute(
            select(func.count()).select_from(AssetNote).where(AssetNote.asset_id == asset_id)
        )
        total = count_result.scalar_one()
        result = await self.session.execute(
            select(AssetNote)
            .options(selectinload(AssetNote.author))
            .where(AssetNote.asset_id == asset_id)
            .order_by(AssetNote.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        return list(result.scalars().all()), total

    async def add_history_event(
        self, *, asset_id: uuid.UUID, event_type: str, detail: str | None, actor_id: uuid.UUID
    ) -> AssetHistory:
        entry = AssetHistory(asset_id=asset_id, event_type=event_type, detail=detail, actor_id=actor_id)
        self.session.add(entry)
        await self.session.flush()
        return entry

    async def list_history_paginated(
        self, *, asset_id: uuid.UUID, page: int, page_size: int
    ) -> tuple[list[AssetHistory], int]:
        count_result = await self.session.execute(
            select(func.count()).select_from(AssetHistory).where(AssetHistory.asset_id == asset_id)
        )
        total = count_result.scalar_one()
        result = await self.session.execute(
            select(AssetHistory)
            .where(AssetHistory.asset_id == asset_id)
            .order_by(AssetHistory.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        return list(result.scalars().all()), total

    async def recent_history(self, *, asset_id: uuid.UUID, limit: int = 10) -> list[AssetHistory]:
        result = await self.session.execute(
            select(AssetHistory).where(AssetHistory.asset_id == asset_id).order_by(AssetHistory.created_at.desc()).limit(limit)
        )
        return list(result.scalars().all())

    async def recent_notes(self, *, asset_id: uuid.UUID, limit: int = 10) -> list[AssetNote]:
        result = await self.session.execute(
            select(AssetNote)
            .options(selectinload(AssetNote.author))
            .where(AssetNote.asset_id == asset_id)
            .order_by(AssetNote.created_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())

    async def archive(self, asset: Asset) -> Asset:
        asset.is_archived = True
        asset.archived_at = datetime.now(UTC)
        await self.session.flush()
        return asset

    async def restore(self, asset: Asset) -> Asset:
        asset.is_archived = False
        asset.archived_at = None
        await self.session.flush()
        return asset

    async def count_active(self, owner_id: uuid.UUID | None) -> int:
        """owner_id=None means no ownership filter -- org-wide count,
        matching every other dashboard aggregate's scoping convention
        (see app/api/v1/dashboard.py: `None` when the caller has
        `view_all_scans`, otherwise `user.id`)."""
        conditions = [Asset.is_archived.is_(False)]
        if owner_id is not None:
            conditions.append(Asset.owner_id == owner_id)
        result = await self.session.execute(select(func.count()).select_from(Asset).where(*conditions))
        return result.scalar_one()

    async def favorites(self, owner_id: uuid.UUID | None, limit: int = 5) -> list[Asset]:
        """owner_id=None means no ownership filter -- see count_active's
        docstring. Ordered by favorited_at (nulls last, since a NULL
        here just means "favorited before this column existed and
        wasn't backfilled" -- see migration 0010's own note) rather
        than updated_at, which moves on any edit, not just favoriting."""
        conditions = [Asset.is_favorite.is_(True), Asset.is_archived.is_(False)]
        if owner_id is not None:
            conditions.append(Asset.owner_id == owner_id)
        result = await self.session.execute(
            self._eager_load(
                select(Asset).where(*conditions).order_by(Asset.favorited_at.desc().nulls_last()).limit(limit)
            )
        )
        return list(result.scalars().unique().all())


class AssetGroupRepository(BaseRepository[AssetGroup]):
    model = AssetGroup

    async def list_for_owner(self, owner_id: uuid.UUID, *, page: int, page_size: int) -> tuple[list[AssetGroup], int]:
        count_result = await self.session.execute(
            select(func.count()).select_from(AssetGroup).where(AssetGroup.owner_id == owner_id)
        )
        total = count_result.scalar_one()
        result = await self.session.execute(
            select(AssetGroup)
            .where(AssetGroup.owner_id == owner_id)
            .order_by(AssetGroup.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        return list(result.scalars().all()), total

    async def asset_count(self, group_id: uuid.UUID) -> int:
        result = await self.session.execute(
            select(func.count()).select_from(AssetGroupMember).where(AssetGroupMember.group_id == group_id)
        )
        return result.scalar_one()


class AssetTagRepository(BaseRepository[AssetTag]):
    model = AssetTag

    async def list_for_owner(self, owner_id: uuid.UUID) -> list[AssetTag]:
        result = await self.session.execute(select(AssetTag).where(AssetTag.owner_id == owner_id).order_by(AssetTag.name))
        return list(result.scalars().all())

    async def get_by_name_and_owner(self, name: str, owner_id: uuid.UUID) -> AssetTag | None:
        result = await self.session.execute(select(AssetTag).where(AssetTag.name == name, AssetTag.owner_id == owner_id))
        return result.scalar_one_or_none()

    async def asset_count(self, tag_id: uuid.UUID) -> int:
        result = await self.session.execute(
            select(func.count()).select_from(AssetTagLink).where(AssetTagLink.tag_id == tag_id)
        )
        return result.scalar_one()
