"""
Schedule routes -- docs/SCHEDULING_API_CONTRACT.md is the binding
contract (also delivered separately to Claude C).

AUTHORIZATION (updated -- Claude A delivered Permission.VIEW_ALL_SCHEDULES):
- Every authenticated user has full CRUD on Schedules they own -- this
  was never gated behind a permission and still isn't; only cross-user
  visibility needed one.
- Cross-user visibility ("view all schedules") is gated on
  `Permission.VIEW_ALL_SCHEDULES` (granted to Super Admin, Security
  Analyst, and Auditor -- a deliberately separate permission from
  `VIEW_ALL_ASSETS`, not shared, even though the same three roles get
  both today; see roles.py's comment for why), replacing the interim
  `role == Role.SUPER_ADMIN` check this module used before that
  permission existed.

Does NOT touch app/services/scan_manager/orchestrator.py (locked) --
these routes only manage Schedule rows. Actually *triggering* a due
schedule (calling the existing scan-creation path when `run_at`
arrives) is the Background Scheduler responsibility, a separate
periodic-task component, not part of this CRUD surface.
"""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError, ValidationAppException
from app.db.session import get_db_session
from app.models.schedule import Schedule
from app.models.user import User
from app.repositories.asset_repository import AssetRepository
from app.repositories.schedule_repository import ScheduleRepository
from app.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, PaginatedResponse
from app.schemas.schedule import (
    ScheduleCreateRequest,
    ScheduleDetailResponse,
    ScheduleResponse,
    ScheduleUpdateRequest,
)
from app.security.dependencies import get_current_user
from app.security.roles import Permission, role_has_permission

router = APIRouter(prefix="/schedules", tags=["schedules"])


def _can_view_all_schedules(user: User) -> bool:
    """See module docstring's AUTHORIZATION note."""
    return role_has_permission(user.role, Permission.VIEW_ALL_SCHEDULES)


def get_schedule_repository(session: AsyncSession = Depends(get_db_session)) -> ScheduleRepository:
    return ScheduleRepository(session)


def get_asset_repository(session: AsyncSession = Depends(get_db_session)) -> AssetRepository:
    return AssetRepository(session)


def _to_response(schedule: Schedule) -> ScheduleResponse:
    return ScheduleResponse(
        id=schedule.id,
        asset_id=schedule.asset_id,
        asset_name=schedule.asset.name,
        profile_id=schedule.profile_id,
        profile_name=schedule.profile.name if schedule.profile else None,
        recurrence_type=schedule.recurrence_type,
        cron_expression=schedule.cron_expression,
        run_at=schedule.run_at,
        status=schedule.status,
        last_run_scan_id=schedule.last_run_scan_id,
        last_run_at=schedule.last_run_at,
        last_run_status=schedule.last_run_status,
        retry_count=schedule.retry_count,
        created_at=schedule.created_at,
        updated_at=schedule.updated_at,
    )


def _validate_recurrence(recurrence_type: str, cron_expression: str | None) -> None:
    if recurrence_type not in ("once", "daily", "weekly", "monthly", "custom"):
        raise ValidationAppException(
            f"Unsupported recurrence_type '{recurrence_type}'.",
            details=[{"field": "recurrence_type", "issue": "must be one of once/daily/weekly/monthly/custom"}],
        )
    if recurrence_type == "custom" and not cron_expression:
        raise ValidationAppException(
            "cron_expression is required when recurrence_type is 'custom'.",
            details=[{"field": "cron_expression", "issue": "required for recurrence_type='custom'"}],
        )
    if recurrence_type != "custom" and cron_expression:
        raise ValidationAppException(
            f"cron_expression must be omitted when recurrence_type is '{recurrence_type}'.",
            details=[{"field": "cron_expression", "issue": f"must be null unless recurrence_type='custom' (got '{recurrence_type}')"}],
        )


async def _get_owned_or_404(schedule_id: uuid.UUID, user: User, repo: ScheduleRepository) -> Schedule:
    schedule = await repo.get_by_id_eager(schedule_id)
    if schedule is None:
        raise NotFoundError(f"Schedule '{schedule_id}' not found.")
    if schedule.owner_id != user.id and not _can_view_all_schedules(user):
        raise NotFoundError(f"Schedule '{schedule_id}' not found.")
    return schedule


async def _get_controllable_or_404(schedule_id: uuid.UUID, user: User, repo: ScheduleRepository) -> Schedule:
    schedule = await repo.get_by_id_eager(schedule_id)
    if schedule is None or (
        schedule.owner_id != user.id
        and not role_has_permission(user.role, Permission.CONTROL_ANY_SCHEDULE)
    ):
        raise NotFoundError(f"Schedule '{schedule_id}' not found.")
    return schedule


@router.post("", response_model=ScheduleResponse, status_code=201, summary="Create a schedule")
async def create_schedule(
    body: ScheduleCreateRequest,
    user: User = Depends(get_current_user),
    repo: ScheduleRepository = Depends(get_schedule_repository),
    asset_repo: AssetRepository = Depends(get_asset_repository),
) -> ScheduleResponse:
    if not role_has_permission(user.role, Permission.RUN_SCANS):
        raise AuthorizationError("Your role does not permit scheduling scans.")
    _validate_recurrence(body.recurrence_type, body.cron_expression)

    if body.run_at <= datetime.now(UTC):
        raise ValidationAppException(
            "run_at must be in the future.", details=[{"field": "run_at", "issue": "must be a future timestamp"}]
        )

    asset = await asset_repo.get_by_id(body.asset_id)
    if asset is None or asset.owner_id != user.id:
        raise NotFoundError(f"Asset '{body.asset_id}' not found.")
    if asset.is_archived:
        raise ConflictError(
            f"Asset '{body.asset_id}' is archived and cannot be scheduled.",
            details=[{"field": "asset_id", "issue": "asset is archived; restore it first"}],
        )

    schedule = await repo.add(
        Schedule(
            asset_id=body.asset_id,
            profile_id=body.profile_id,
            owner_id=user.id,
            recurrence_type=body.recurrence_type,
            cron_expression=body.cron_expression,
            run_at=body.run_at,
            status="active",
        )
    )
    await repo.session.commit()
    schedule = await repo.get_by_id_eager(schedule.id)
    return _to_response(schedule)


@router.get("", response_model=PaginatedResponse[ScheduleResponse], summary="List schedules")
async def list_schedules(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    sort: str = Query(default="run_at"),
    status: str | None = Query(default=None),
    asset_id: uuid.UUID | None = Query(default=None),
    user: User = Depends(get_current_user),
    repo: ScheduleRepository = Depends(get_schedule_repository),
) -> PaginatedResponse[ScheduleResponse]:
    descending = sort.startswith("-")
    sort_field = sort.lstrip("-")
    if sort_field not in ("run_at", "created_at"):
        raise ValidationAppException(
            f"Unsupported sort field '{sort_field}'.",
            details=[{"field": "sort", "issue": f"'{sort_field}' is not supported; use 'run_at' or 'created_at'"}],
        )

    owner_id = None if _can_view_all_schedules(user) else user.id
    schedules, total = await repo.list_paginated(
        owner_id=owner_id, page=page, page_size=page_size, sort_field=sort_field, descending=descending, status=status, asset_id=asset_id
    )
    items = [_to_response(s) for s in schedules]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


@router.get("/{schedule_id}", response_model=ScheduleDetailResponse, summary="Get schedule detail")
async def get_schedule(
    schedule_id: uuid.UUID, user: User = Depends(get_current_user), repo: ScheduleRepository = Depends(get_schedule_repository)
) -> ScheduleDetailResponse:
    schedule = await _get_owned_or_404(schedule_id, user, repo)
    base = _to_response(schedule)
    # run_history is a placeholder empty list until the Background
    # Scheduler (separate component) starts actually writing runs --
    # per this task's own instruction: return a valid empty response
    # rather than fabricate history that hasn't happened yet.
    return ScheduleDetailResponse(**base.model_dump(), run_history=[])


@router.patch("/{schedule_id}", response_model=ScheduleResponse, summary="Edit a schedule")
async def update_schedule(
    schedule_id: uuid.UUID,
    body: ScheduleUpdateRequest,
    user: User = Depends(get_current_user),
    repo: ScheduleRepository = Depends(get_schedule_repository),
) -> ScheduleResponse:
    schedule = await _get_controllable_or_404(schedule_id, user, repo)
    if schedule.status in ("cancelled", "completed"):
        raise ConflictError(
            f"Schedule '{schedule_id}' is {schedule.status} and cannot be edited.",
            details=[{"field": "status", "issue": f"editing a {schedule.status} schedule is not allowed"}],
        )

    new_recurrence = body.recurrence_type if body.recurrence_type is not None else schedule.recurrence_type
    new_cron = body.cron_expression if body.cron_expression is not None else schedule.cron_expression
    if body.recurrence_type is not None or body.cron_expression is not None:
        _validate_recurrence(new_recurrence, new_cron)

    if body.profile_id is not None:
        schedule.profile_id = body.profile_id
    if body.recurrence_type is not None:
        schedule.recurrence_type = body.recurrence_type
    if body.cron_expression is not None:
        schedule.cron_expression = body.cron_expression
    if body.run_at is not None:
        if body.run_at <= datetime.now(UTC):
            raise ValidationAppException(
                "run_at must be in the future.", details=[{"field": "run_at", "issue": "must be a future timestamp"}]
            )
        schedule.run_at = body.run_at

    await repo.session.commit()
    schedule = await repo.get_by_id_eager(schedule.id)
    return _to_response(schedule)


@router.post("/{schedule_id}/pause", response_model=ScheduleResponse, summary="Pause a schedule")
async def pause_schedule(
    schedule_id: uuid.UUID, user: User = Depends(get_current_user), repo: ScheduleRepository = Depends(get_schedule_repository)
) -> ScheduleResponse:
    schedule = await _get_controllable_or_404(schedule_id, user, repo)
    if schedule.status not in ("active", "paused"):
        raise ConflictError(
            f"Schedule '{schedule_id}' is {schedule.status} and cannot be paused.",
            details=[{"field": "status", "issue": f"cannot pause a {schedule.status} schedule"}],
        )
    schedule.status = "paused"  # idempotent -- already-paused is still 200, matching the toggle pattern in scans.py
    await repo.session.commit()
    schedule = await repo.get_by_id_eager(schedule.id)
    return _to_response(schedule)


@router.post("/{schedule_id}/resume", response_model=ScheduleResponse, summary="Resume a paused schedule")
async def resume_schedule(
    schedule_id: uuid.UUID, user: User = Depends(get_current_user), repo: ScheduleRepository = Depends(get_schedule_repository)
) -> ScheduleResponse:
    schedule = await _get_controllable_or_404(schedule_id, user, repo)
    if schedule.status != "paused":
        raise ConflictError(
            f"Schedule '{schedule_id}' is {schedule.status}, not paused.",
            details=[{"field": "status", "issue": "can only resume a paused schedule"}],
        )
    schedule.status = "active"  # run_at intentionally unchanged -- resumes the original cadence, not "now"
    await repo.session.commit()
    schedule = await repo.get_by_id_eager(schedule.id)
    return _to_response(schedule)


@router.delete("/{schedule_id}", status_code=204, summary="Cancel a schedule")
async def cancel_schedule(
    schedule_id: uuid.UUID, user: User = Depends(get_current_user), repo: ScheduleRepository = Depends(get_schedule_repository)
) -> None:
    schedule = await _get_controllable_or_404(schedule_id, user, repo)
    if schedule.status in ("cancelled", "completed"):
        raise ConflictError(
            f"Schedule '{schedule_id}' is already {schedule.status}.",
            details=[{"field": "status", "issue": f"already {schedule.status}"}],
        )
    schedule.status = "cancelled"  # soft-cancel: row retained, not hard-deleted, per SCHEDULING_API_CONTRACT.md
    await repo.session.commit()
