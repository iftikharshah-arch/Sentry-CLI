"""
Scan Profile routes -- docs/SCAN_PROFILE_API_CONTRACT.md is the
binding contract (also delivered separately to Claude C). Same
interim-authorization posture as assets.py/schedules.py -- built-in
profiles (is_builtin=True) are never owner-editable regardless of who's
asking, so most of this domain doesn't actually need the Permission-
enum dependency the other two files flag; only "can I edit a profile I
don't own" would, and that's simply always "no" here (owner-only,
built-ins excepted, no cross-user edit case exists for profiles the
way it does for viewing another user's assets/schedules).
"""

import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError, ValidationAppException
from app.db.session import get_db_session
from app.models.scan_profile import ScanProfile
from app.models.user import User
from app.repositories.scan_profile_repository import ScanProfileRepository
from app.repositories.schedule_repository import ScheduleRepository
from app.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, PaginatedResponse
from app.schemas.scan_profile import (
    ProfileSettingsPayload,
    ScanProfileCloneRequest,
    ScanProfileCreateRequest,
    ScanProfileExport,
    ScanProfileResponse,
    ScanProfileUpdateRequest,
)
from app.security.dependencies import get_current_user

router = APIRouter(prefix="/profiles", tags=["scan-profiles"])

_VALID_MODULE_KEYS = frozenset(
    {
        "dns_scanner",
        "port_scanner",
        "service_scanner",
        "technology_scanner",
        "header_scanner",
        "security_header_scanner",
        "tls_scanner",
        "robots_scanner",
        "directory_scanner",
        "sensitive_file_scanner",
        "sqli_scanner",
        "xss_scanner",
        "http_method_scanner",
        "open_redirect_scanner",
        "email_security_scanner",
        "api_security_scanner",
    }
)


def get_scan_profile_repository(session: AsyncSession = Depends(get_db_session)) -> ScanProfileRepository:
    return ScanProfileRepository(session)


def get_schedule_repository(session: AsyncSession = Depends(get_db_session)) -> ScheduleRepository:
    return ScheduleRepository(session)


def _validate_module_keys(module_keys: list[str]) -> None:
    if not module_keys:
        raise ValidationAppException(
            "At least one module is required.", details=[{"field": "module_keys", "issue": "must not be empty"}]
        )
    unknown = [k for k in module_keys if k not in _VALID_MODULE_KEYS]
    if unknown:
        raise ValidationAppException(
            f"Unknown module key(s): {', '.join(unknown)}.",
            details=[{"field": "module_keys", "issue": f"'{k}' is not a registered scanner module"} for k in unknown],
        )


def _to_response(profile: ScanProfile) -> ScanProfileResponse:
    settings = profile.settings
    return ScanProfileResponse(
        id=profile.id,
        name=profile.name,
        description=profile.description,
        is_builtin=profile.is_builtin,
        owner_id=profile.owner_id,
        module_keys=[m.module_key for m in profile.modules if m.enabled],
        settings=ProfileSettingsPayload(
            port_scan_ports=settings.port_scan_ports if settings else None,
            directory_wordlist=settings.directory_wordlist if settings else None,
            concurrency_override=settings.concurrency_override if settings else None,
        ),
        created_at=profile.created_at,
        updated_at=profile.updated_at,
    )


async def _get_visible_or_404(profile_id: uuid.UUID, user: User, repo: ScanProfileRepository) -> ScanProfile:
    profile = await repo.get_by_id_eager(profile_id)
    if profile is None:
        raise NotFoundError(f"Scan profile '{profile_id}' not found.")
    if not profile.is_builtin and profile.owner_id != user.id:
        raise NotFoundError(f"Scan profile '{profile_id}' not found.")
    return profile


@router.post("", response_model=ScanProfileResponse, status_code=201, summary="Create a custom scan profile")
async def create_profile(
    body: ScanProfileCreateRequest, user: User = Depends(get_current_user), repo: ScanProfileRepository = Depends(get_scan_profile_repository)
) -> ScanProfileResponse:
    _validate_module_keys(body.module_keys)

    existing = await repo.get_by_name_and_owner(body.name, user.id)
    if existing is not None:
        raise ConflictError(
            f"A profile named '{body.name}' already exists.", details=[{"field": "name", "issue": "duplicate profile name for this owner"}]
        )

    profile = await repo.add(ScanProfile(name=body.name, description=body.description, owner_id=user.id, is_builtin=False))
    await repo.set_modules(profile, body.module_keys)
    await repo.upsert_settings(
        profile,
        port_scan_ports=body.settings.port_scan_ports,
        directory_wordlist=body.settings.directory_wordlist,
        concurrency_override=body.settings.concurrency_override,
    )
    await repo.session.commit()
    profile = await repo.get_by_id_eager(profile.id)
    return _to_response(profile)


@router.get("", response_model=PaginatedResponse[ScanProfileResponse], summary="List scan profiles")
async def list_profiles(
    page: int = 1,
    page_size: int = DEFAULT_PAGE_SIZE,
    sort: str = "name",
    is_builtin: bool | None = None,
    search: str | None = None,
    user: User = Depends(get_current_user),
    repo: ScanProfileRepository = Depends(get_scan_profile_repository),
) -> PaginatedResponse[ScanProfileResponse]:
    page_size = min(page_size, MAX_PAGE_SIZE)
    descending = sort.startswith("-")
    sort_field = sort.lstrip("-")
    if sort_field not in ("name", "created_at"):
        raise ValidationAppException(
            f"Unsupported sort field '{sort_field}'.",
            details=[{"field": "sort", "issue": f"'{sort_field}' is not supported; use 'name' or 'created_at'"}],
        )

    profiles, total = await repo.list_paginated(
        owner_id=user.id, page=page, page_size=page_size, sort_field=sort_field, descending=descending, is_builtin=is_builtin, search=search
    )
    items = [_to_response(p) for p in profiles]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


@router.get("/{profile_id}", response_model=ScanProfileResponse, summary="Get scan profile detail")
async def get_profile(
    profile_id: uuid.UUID, user: User = Depends(get_current_user), repo: ScanProfileRepository = Depends(get_scan_profile_repository)
) -> ScanProfileResponse:
    profile = await _get_visible_or_404(profile_id, user, repo)
    return _to_response(profile)


@router.patch("/{profile_id}", response_model=ScanProfileResponse, summary="Edit a custom scan profile")
async def update_profile(
    profile_id: uuid.UUID,
    body: ScanProfileUpdateRequest,
    user: User = Depends(get_current_user),
    repo: ScanProfileRepository = Depends(get_scan_profile_repository),
) -> ScanProfileResponse:
    profile = await _get_visible_or_404(profile_id, user, repo)
    if profile.is_builtin:
        raise AuthorizationError(f"Built-in profile '{profile_id}' cannot be edited.")

    if body.name is not None:
        profile.name = body.name
    if body.description is not None:
        profile.description = body.description
    if body.module_keys is not None:
        _validate_module_keys(body.module_keys)
        await repo.set_modules(profile, body.module_keys)
    if body.settings is not None:
        await repo.upsert_settings(
            profile,
            port_scan_ports=body.settings.port_scan_ports,
            directory_wordlist=body.settings.directory_wordlist,
            concurrency_override=body.settings.concurrency_override,
        )

    await repo.session.commit()
    profile = await repo.get_by_id_eager(profile.id)
    return _to_response(profile)


@router.delete("/{profile_id}", status_code=204, summary="Delete a custom scan profile")
async def delete_profile(
    profile_id: uuid.UUID,
    user: User = Depends(get_current_user),
    repo: ScanProfileRepository = Depends(get_scan_profile_repository),
    schedule_repo: ScheduleRepository = Depends(get_schedule_repository),
) -> None:
    profile = await _get_visible_or_404(profile_id, user, repo)
    if profile.is_builtin:
        raise AuthorizationError(f"Built-in profile '{profile_id}' cannot be deleted.")

    referencing = await schedule_repo.references_profile(profile_id)
    if referencing:
        raise ConflictError(
            f"Profile '{profile_id}' is referenced by {len(referencing)} active schedule(s).",
            details=[{"field": "id", "issue": f"referenced by schedule(s): {', '.join(str(s) for s in referencing)}"}],
        )

    await repo.delete(profile)
    await repo.session.commit()


@router.post("/{profile_id}/clone", response_model=ScanProfileResponse, status_code=201, summary="Clone a scan profile")
async def clone_profile(
    profile_id: uuid.UUID,
    body: ScanProfileCloneRequest,
    user: User = Depends(get_current_user),
    repo: ScanProfileRepository = Depends(get_scan_profile_repository),
) -> ScanProfileResponse:
    source = await _get_visible_or_404(profile_id, user, repo)

    existing = await repo.get_by_name_and_owner(body.name, user.id)
    if existing is not None:
        raise ConflictError(
            f"A profile named '{body.name}' already exists.", details=[{"field": "name", "issue": "duplicate profile name for this owner"}]
        )

    clone = await repo.add(ScanProfile(name=body.name, description=source.description, owner_id=user.id, is_builtin=False))
    await repo.set_modules(clone, [m.module_key for m in source.modules if m.enabled])
    if source.settings is not None:
        await repo.upsert_settings(
            clone,
            port_scan_ports=source.settings.port_scan_ports,
            directory_wordlist=source.settings.directory_wordlist,
            concurrency_override=source.settings.concurrency_override,
        )
    await repo.session.commit()
    clone = await repo.get_by_id_eager(clone.id)
    return _to_response(clone)


@router.get("/{profile_id}/export", response_model=ScanProfileExport, summary="Export a scan profile")
async def export_profile(
    profile_id: uuid.UUID, user: User = Depends(get_current_user), repo: ScanProfileRepository = Depends(get_scan_profile_repository)
) -> ScanProfileExport:
    profile = await _get_visible_or_404(profile_id, user, repo)
    settings = profile.settings
    return ScanProfileExport(
        name=profile.name,
        description=profile.description,
        module_keys=[m.module_key for m in profile.modules if m.enabled],
        settings=ProfileSettingsPayload(
            port_scan_ports=settings.port_scan_ports if settings else None,
            directory_wordlist=settings.directory_wordlist if settings else None,
            concurrency_override=settings.concurrency_override if settings else None,
        ),
    )


@router.post("/import", response_model=ScanProfileResponse, status_code=201, summary="Import a scan profile")
async def import_profile(
    body: ScanProfileExport, user: User = Depends(get_current_user), repo: ScanProfileRepository = Depends(get_scan_profile_repository)
) -> ScanProfileResponse:
    if body.format_version != 1:
        raise ValidationAppException(
            f"Unrecognized format_version {body.format_version}.",
            details=[{"field": "format_version", "issue": "this backend only recognizes format_version=1"}],
        )
    _validate_module_keys(body.module_keys)

    existing = await repo.get_by_name_and_owner(body.name, user.id)
    if existing is not None:
        raise ConflictError(
            f"A profile named '{body.name}' already exists.", details=[{"field": "name", "issue": "duplicate profile name for this owner"}]
        )

    profile = await repo.add(ScanProfile(name=body.name, description=body.description, owner_id=user.id, is_builtin=False))
    await repo.set_modules(profile, body.module_keys)
    await repo.upsert_settings(
        profile,
        port_scan_ports=body.settings.port_scan_ports,
        directory_wordlist=body.settings.directory_wordlist,
        concurrency_override=body.settings.concurrency_override,
    )
    await repo.session.commit()
    profile = await repo.get_by_id_eager(profile.id)
    return _to_response(profile)
