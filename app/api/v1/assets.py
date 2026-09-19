"""
Asset/AssetGroup/AssetTag routes -- docs/ASSET_API_CONTRACT.md is the
binding contract (also delivered separately to Claude C for frontend
work). Three routers in one file since the resources are small and
tightly related (mirrors this file's own single-responsibility scope,
not a departure from the one-router-per-file pattern elsewhere -- see
main.py's include_router calls, each router still gets its own prefix).

AUTHORIZATION (updated -- Claude A delivered Permission.VIEW_ALL_ASSETS):
- Every authenticated user has full CRUD on Assets/Groups/Tags/Notes
  they own (ownership = owner_id == current user) -- this was never
  gated behind a permission and still isn't; only cross-user visibility
  needed one.
- Cross-user visibility ("view all assets") is gated on
  `Permission.VIEW_ALL_ASSETS` (granted to Super Admin, Security
  Analyst, and Auditor -- the same three roles VIEW_ALL_SCANS grants,
  see roles.py), replacing the interim `role == Role.SUPER_ADMIN` check
  this module used before that permission existed.
"""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppException
from app.db.session import get_db_session
from app.models.asset import Asset, AssetGroup, AssetTag
from app.models.user import User
from app.repositories.asset_repository import AssetGroupRepository, AssetRepository, AssetTagRepository
from app.repositories.target_repository import TargetRepository
from app.schemas.asset import (
    AssetCreateRequest,
    AssetDetailResponse,
    AssetGroupCreateRequest,
    AssetGroupDetailResponse,
    AssetGroupUpdateRequest,
    AssetHistoryResponse,
    AssetNoteCreateRequest,
    AssetNoteResponse,
    AssetResponse,
    AssetTagCreateRequest,
    AssetTagDetailResponse,
    AssetUpdateRequest,
)
from app.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, PaginatedResponse
from app.security.dependencies import get_current_user
from app.security.roles import Permission, role_has_permission

router = APIRouter(prefix="/assets", tags=["assets"])
group_router = APIRouter(prefix="/asset-groups", tags=["assets"])
tag_router = APIRouter(prefix="/tags", tags=["assets"])


def _can_view_all_assets(user: User) -> bool:
    """See module docstring's AUTHORIZATION note."""
    return role_has_permission(user.role, Permission.VIEW_ALL_ASSETS)


def get_asset_repository(session: AsyncSession = Depends(get_db_session)) -> AssetRepository:
    return AssetRepository(session)


def get_asset_group_repository(session: AsyncSession = Depends(get_db_session)) -> AssetGroupRepository:
    return AssetGroupRepository(session)


def get_asset_tag_repository(session: AsyncSession = Depends(get_db_session)) -> AssetTagRepository:
    return AssetTagRepository(session)


def get_target_repository(session: AsyncSession = Depends(get_db_session)) -> TargetRepository:
    return TargetRepository(session)


async def _to_response(asset: Asset) -> AssetResponse:
    return AssetResponse(
        id=asset.id,
        target_id=asset.target_id,
        target_value=asset.target.value,
        name=asset.name,
        owner_id=asset.owner_id,
        environment=asset.environment,
        is_favorite=asset.is_favorite,
        is_archived=asset.is_archived,
        tags=[{"id": link.tag.id, "name": link.tag.name, "color": link.tag.color} for link in asset.tag_links],
        groups=[{"id": link.group.id, "name": link.group.name} for link in asset.group_links],
        created_at=asset.created_at,
        updated_at=asset.updated_at,
    )


async def _get_owned_or_404(asset_id: uuid.UUID, user: User, repo: AssetRepository) -> Asset:
    asset = await repo.get_by_id_eager(asset_id)
    if asset is None:
        raise NotFoundError(f"Asset '{asset_id}' not found.")
    if asset.owner_id != user.id and not _can_view_all_assets(user):
        raise NotFoundError(f"Asset '{asset_id}' not found.")  # 404, not 403 -- don't leak existence to non-owners
    return asset


async def _get_manageable_or_404(asset_id: uuid.UUID, user: User, repo: AssetRepository) -> Asset:
    asset = await repo.get_by_id_eager(asset_id)
    if asset is None or (
        asset.owner_id != user.id
        and not role_has_permission(user.role, Permission.MANAGE_ALL_ASSETS)
    ):
        raise NotFoundError(f"Asset '{asset_id}' not found.")
    return asset


@router.post("", response_model=AssetResponse, status_code=201, summary="Create an asset")
async def create_asset(
    body: AssetCreateRequest,
    user: User = Depends(get_current_user),
    repo: AssetRepository = Depends(get_asset_repository),
    target_repo: TargetRepository = Depends(get_target_repository),
) -> AssetResponse:
    target = await target_repo.get_by_id(body.target_id)
    if target is None or (
        target.created_by != user.id
        and not role_has_permission(user.role, Permission.SCAN_ANY_TARGET)
    ):
        raise NotFoundError(f"Target '{body.target_id}' not found.")

    existing = await repo.get_by_target_id(body.target_id)
    if existing is not None:
        if existing.owner_id == user.id:
            # Creating the same logical asset again is an idempotent
            # operation. This commonly happens when the UI's "new target"
            # flow receives the existing Target row from POST /targets.
            # Reactivate archived assets so they immediately become selectable
            # in the scan wizard, which intentionally lists active assets only.
            existing.name = body.name or existing.name
            existing.environment = body.environment
            existing.is_archived = False
            existing.archived_at = None
            existing = await repo.get_by_id_eager(existing.id)
            await repo.set_groups(existing, body.group_ids)
            await repo.set_tags(existing, body.tag_ids)
            await repo.add_history_event(
                asset_id=existing.id, event_type="reactivated", detail="Reused existing target", actor_id=user.id
            )
            await repo.session.commit()
            existing = await repo.get_by_id_eager(existing.id)
            return await _to_response(existing)
        raise ConflictError(
            "This target is already assigned to an asset owned by another user.",
            details=[{"field": "target_id", "issue": "an Asset already wraps this Target (1:1)"}],
        )

    asset = await repo.add(
        Asset(
            target_id=body.target_id,
            name=body.name or target.value,
            owner_id=user.id,
            environment=body.environment,
        )
    )
    # Bug fix (flagged during Claude D's RBAC testing, verified
    # independently before applying): `asset` here comes straight from
    # repo.add() -- session.add() + flush(), no query. Once an object
    # has been flushed (has a real PK), SQLAlchemy's default lazy-
    # loading strategy no longer treats its relationship collections as
    # "transient, guaranteed empty" -- accessing group_links/tag_links
    # inside set_groups/set_tags requires an actual load, and a bare
    # synchronous attribute access can't do that under async SQLAlchemy
    # (no active greenlet context at that point), so it raised
    # MissingGreenlet on every call, unconditionally. Re-fetching with
    # get_by_id_eager (same call already made after commit below, just
    # done once earlier too) gives set_groups/set_tags a properly
    # loaded collection to work with. Verified empirically with a
    # minimal reproduction before applying this, not just reasoned
    # through -- the failure mode is real and this specific fix
    # resolves it.
    asset = await repo.get_by_id_eager(asset.id)
    await repo.set_groups(asset, body.group_ids)
    await repo.set_tags(asset, body.tag_ids)
    await repo.add_history_event(asset_id=asset.id, event_type="created", detail=None, actor_id=user.id)
    await repo.session.commit()

    asset = await repo.get_by_id_eager(asset.id)
    return await _to_response(asset)


@router.get("", response_model=PaginatedResponse[AssetResponse], summary="List assets")
async def list_assets(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    sort: str = Query(default="-created_at"),
    environment: str | None = Query(default=None),
    group_id: uuid.UUID | None = Query(default=None),
    tag_id: uuid.UUID | None = Query(default=None),
    is_favorite: bool | None = Query(default=None),
    is_archived: bool = Query(default=False),
    search: str | None = Query(default=None),
    user: User = Depends(get_current_user),
    repo: AssetRepository = Depends(get_asset_repository),
) -> PaginatedResponse[AssetResponse]:
    descending = sort.startswith("-")
    sort_field = sort.lstrip("-")
    if sort_field not in ("name", "created_at"):
        raise ValidationAppException(
            f"Unsupported sort field '{sort_field}'.",
            details=[{"field": "sort", "issue": f"'{sort_field}' is not supported; use 'name' or 'created_at'"}],
        )

    owner_id = None if _can_view_all_assets(user) else user.id
    assets, total = await repo.list_paginated(
        owner_id=owner_id,
        page=page,
        page_size=page_size,
        sort_field=sort_field,
        descending=descending,
        environment=environment,
        group_id=group_id,
        tag_id=tag_id,
        is_favorite=is_favorite,
        is_archived=is_archived,
        search=search,
    )
    items = [await _to_response(a) for a in assets]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


@router.get("/{asset_id}", response_model=AssetDetailResponse, summary="Get asset detail")
async def get_asset(
    asset_id: uuid.UUID,
    user: User = Depends(get_current_user),
    repo: AssetRepository = Depends(get_asset_repository),
) -> AssetDetailResponse:
    asset = await _get_owned_or_404(asset_id, user, repo)
    base = await _to_response(asset)
    notes = await repo.recent_notes(asset_id=asset.id)
    history = await repo.recent_history(asset_id=asset.id)
    return AssetDetailResponse(
        **base.model_dump(),
        notes=[
            AssetNoteResponse(
                id=n.id, asset_id=n.asset_id, author_id=n.author_id, author_username=n.author.username, body=n.body, created_at=n.created_at
            )
            for n in notes
        ],
        recent_history=[
            AssetHistoryResponse(
                id=h.id, asset_id=h.asset_id, event_type=h.event_type, detail=h.detail, actor_id=h.actor_id, created_at=h.created_at
            )
            for h in history
        ],
    )


@router.patch("/{asset_id}", response_model=AssetResponse, summary="Update an asset")
async def update_asset(
    asset_id: uuid.UUID,
    body: AssetUpdateRequest,
    user: User = Depends(get_current_user),
    repo: AssetRepository = Depends(get_asset_repository),
) -> AssetResponse:
    asset = await _get_manageable_or_404(asset_id, user, repo)

    if body.name is not None:
        asset.name = body.name
    if body.environment is not None:
        asset.environment = body.environment
    if body.group_ids is not None:
        await repo.set_groups(asset, body.group_ids)
    if body.tag_ids is not None:
        await repo.set_tags(asset, body.tag_ids)

    await repo.add_history_event(asset_id=asset.id, event_type="updated", detail=None, actor_id=user.id)
    await repo.session.commit()

    asset = await repo.get_by_id_eager(asset.id)
    return await _to_response(asset)


@router.delete("/{asset_id}", status_code=204, summary="Delete an asset")
async def delete_asset(
    asset_id: uuid.UUID,
    user: User = Depends(get_current_user),
    repo: AssetRepository = Depends(get_asset_repository),
) -> None:
    asset = await _get_manageable_or_404(asset_id, user, repo)
    await repo.delete(asset)
    await repo.session.commit()


@router.post("/{asset_id}/favorite", response_model=AssetResponse, summary="Mark as favorite")
async def favorite_asset(
    asset_id: uuid.UUID, user: User = Depends(get_current_user), repo: AssetRepository = Depends(get_asset_repository)
) -> AssetResponse:
    asset = await _get_manageable_or_404(asset_id, user, repo)
    asset.is_favorite = True
    asset.favorited_at = datetime.now(UTC)
    await repo.session.commit()
    asset = await repo.get_by_id_eager(asset.id)
    return await _to_response(asset)


@router.delete("/{asset_id}/favorite", response_model=AssetResponse, summary="Unmark as favorite")
async def unfavorite_asset(
    asset_id: uuid.UUID, user: User = Depends(get_current_user), repo: AssetRepository = Depends(get_asset_repository)
) -> AssetResponse:
    asset = await _get_manageable_or_404(asset_id, user, repo)
    asset.is_favorite = False
    # favorited_at intentionally left as-is, not cleared: it's a
    # historical "when was this last favorited" record, not a status
    # flag -- clearing it here would break the "most-recently-
    # favorited" backfill semantics if the asset gets re-favorited
    # later without ever having a truly new favorited_at to distinguish
    # it. is_favorite=False already fully excludes it from the
    # favorites() query regardless of what favorited_at holds.
    await repo.session.commit()
    asset = await repo.get_by_id_eager(asset.id)
    return await _to_response(asset)


@router.post("/{asset_id}/archive", response_model=AssetResponse, summary="Archive an asset")
async def archive_asset(
    asset_id: uuid.UUID, user: User = Depends(get_current_user), repo: AssetRepository = Depends(get_asset_repository)
) -> AssetResponse:
    asset = await _get_manageable_or_404(asset_id, user, repo)
    await repo.archive(asset)
    await repo.add_history_event(asset_id=asset.id, event_type="archived", detail=None, actor_id=user.id)
    await repo.session.commit()
    asset = await repo.get_by_id_eager(asset.id)
    return await _to_response(asset)


@router.post("/{asset_id}/restore", response_model=AssetResponse, summary="Restore an archived asset")
async def restore_asset(
    asset_id: uuid.UUID, user: User = Depends(get_current_user), repo: AssetRepository = Depends(get_asset_repository)
) -> AssetResponse:
    asset = await _get_manageable_or_404(asset_id, user, repo)
    await repo.restore(asset)
    await repo.add_history_event(asset_id=asset.id, event_type="restored", detail=None, actor_id=user.id)
    await repo.session.commit()
    asset = await repo.get_by_id_eager(asset.id)
    return await _to_response(asset)


@router.post("/{asset_id}/notes", response_model=AssetNoteResponse, status_code=201, summary="Add a note")
async def add_asset_note(
    asset_id: uuid.UUID,
    body: AssetNoteCreateRequest,
    user: User = Depends(get_current_user),
    repo: AssetRepository = Depends(get_asset_repository),
) -> AssetNoteResponse:
    await _get_manageable_or_404(asset_id, user, repo)
    note = await repo.add_note(asset_id=asset_id, author_id=user.id, body=body.body)
    await repo.add_history_event(asset_id=asset_id, event_type="note_added", detail=None, actor_id=user.id)
    await repo.session.commit()
    return AssetNoteResponse(
        id=note.id, asset_id=note.asset_id, author_id=note.author_id, author_username=user.username, body=note.body, created_at=note.created_at
    )


@router.get("/{asset_id}/notes", response_model=PaginatedResponse[AssetNoteResponse], summary="List notes")
async def list_asset_notes(
    asset_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    user: User = Depends(get_current_user),
    repo: AssetRepository = Depends(get_asset_repository),
) -> PaginatedResponse[AssetNoteResponse]:
    await _get_owned_or_404(asset_id, user, repo)
    notes, total = await repo.list_notes_paginated(asset_id=asset_id, page=page, page_size=page_size)
    items = [
        AssetNoteResponse(id=n.id, asset_id=n.asset_id, author_id=n.author_id, author_username=n.author.username, body=n.body, created_at=n.created_at)
        for n in notes
    ]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


@router.get("/{asset_id}/history", response_model=PaginatedResponse[AssetHistoryResponse], summary="List audit history")
async def list_asset_history(
    asset_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    user: User = Depends(get_current_user),
    repo: AssetRepository = Depends(get_asset_repository),
) -> PaginatedResponse[AssetHistoryResponse]:
    await _get_owned_or_404(asset_id, user, repo)
    history, total = await repo.list_history_paginated(asset_id=asset_id, page=page, page_size=page_size)
    items = [
        AssetHistoryResponse(id=h.id, asset_id=h.asset_id, event_type=h.event_type, detail=h.detail, actor_id=h.actor_id, created_at=h.created_at)
        for h in history
    ]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


# --- Asset Groups ---


@group_router.post("", response_model=AssetGroupDetailResponse, status_code=201, summary="Create an asset group")
async def create_asset_group(
    body: AssetGroupCreateRequest,
    user: User = Depends(get_current_user),
    repo: AssetGroupRepository = Depends(get_asset_group_repository),
) -> AssetGroupDetailResponse:
    group = await repo.add(AssetGroup(name=body.name, description=body.description, owner_id=user.id))
    await repo.session.commit()
    return AssetGroupDetailResponse(id=group.id, name=group.name, description=group.description, asset_count=0, created_at=group.created_at)


@group_router.get("", response_model=PaginatedResponse[AssetGroupDetailResponse], summary="List asset groups")
async def list_asset_groups(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    user: User = Depends(get_current_user),
    repo: AssetGroupRepository = Depends(get_asset_group_repository),
) -> PaginatedResponse[AssetGroupDetailResponse]:
    groups, total = await repo.list_for_owner(user.id, page=page, page_size=page_size)
    items = []
    for g in groups:
        count = await repo.asset_count(g.id)
        items.append(AssetGroupDetailResponse(id=g.id, name=g.name, description=g.description, asset_count=count, created_at=g.created_at))
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


@group_router.patch("/{group_id}", response_model=AssetGroupDetailResponse, summary="Update an asset group")
async def update_asset_group(
    group_id: uuid.UUID,
    body: AssetGroupUpdateRequest,
    user: User = Depends(get_current_user),
    repo: AssetGroupRepository = Depends(get_asset_group_repository),
) -> AssetGroupDetailResponse:
    group = await repo.get_by_id(group_id)
    if group is None or group.owner_id != user.id:
        raise NotFoundError(f"Asset group '{group_id}' not found.")
    if body.name is not None:
        group.name = body.name
    if body.description is not None:
        group.description = body.description
    await repo.session.commit()
    count = await repo.asset_count(group.id)
    return AssetGroupDetailResponse(id=group.id, name=group.name, description=group.description, asset_count=count, created_at=group.created_at)


@group_router.delete("/{group_id}", status_code=204, summary="Delete an asset group")
async def delete_asset_group(
    group_id: uuid.UUID,
    user: User = Depends(get_current_user),
    repo: AssetGroupRepository = Depends(get_asset_group_repository),
) -> None:
    group = await repo.get_by_id(group_id)
    if group is None or group.owner_id != user.id:
        raise NotFoundError(f"Asset group '{group_id}' not found.")
    await repo.delete(group)  # cascades asset_group_members via FK ondelete=CASCADE; assets themselves untouched
    await repo.session.commit()


# --- Tags ---


@tag_router.post("", response_model=AssetTagDetailResponse, status_code=201, summary="Create a tag")
async def create_tag(
    body: AssetTagCreateRequest,
    user: User = Depends(get_current_user),
    repo: AssetTagRepository = Depends(get_asset_tag_repository),
) -> AssetTagDetailResponse:
    existing = await repo.get_by_name_and_owner(body.name, user.id)
    if existing is not None:
        raise ConflictError(f"Tag '{body.name}' already exists.", details=[{"field": "name", "issue": "duplicate tag name for this owner"}])
    tag = await repo.add(AssetTag(name=body.name, color=body.color, owner_id=user.id))
    await repo.session.commit()
    return AssetTagDetailResponse(id=tag.id, name=tag.name, color=tag.color, asset_count=0)


@tag_router.get("", response_model=list[AssetTagDetailResponse], summary="List tags")
async def list_tags(
    user: User = Depends(get_current_user), repo: AssetTagRepository = Depends(get_asset_tag_repository)
) -> list[AssetTagDetailResponse]:
    tags = await repo.list_for_owner(user.id)
    result = []
    for t in tags:
        count = await repo.asset_count(t.id)
        result.append(AssetTagDetailResponse(id=t.id, name=t.name, color=t.color, asset_count=count))
    return result


@tag_router.delete("/{tag_id}", status_code=204, summary="Delete a tag")
async def delete_tag(
    tag_id: uuid.UUID, user: User = Depends(get_current_user), repo: AssetTagRepository = Depends(get_asset_tag_repository)
) -> None:
    tag = await repo.get_by_id(tag_id)
    if tag is None or tag.owner_id != user.id:
        raise NotFoundError(f"Tag '{tag_id}' not found.")
    await repo.delete(tag)  # cascades asset_tag_links via FK ondelete=CASCADE; assets themselves untouched
    await repo.session.commit()
