"""
Target routes -- POST/GET /api/v1/targets, GET /api/v1/targets/{id}.

Per API_CONTRACTS.md §2: "Server re-validates format regardless of
client-side validation, and applies the SSRF/scope guard from
ThreatModel.md." That guard is `validate_target_submission`.
"""

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundError, ValidationAppException
from app.db.session import get_db_session
from app.models.target import Target
from app.repositories.target_repository import TargetRepository
from app.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, PaginatedResponse
from app.schemas.target import TargetCreateRequest, TargetResponse
from app.security.dependencies import get_current_user
from app.security.roles import Permission, role_has_permission
from app.engine.security.target_validation import validate_target_submission
from app.models.user import User

router = APIRouter(prefix="/targets", tags=["targets"])


def get_target_repository(session: AsyncSession = Depends(get_db_session)) -> TargetRepository:
    return TargetRepository(session)


@router.post(
    "",
    response_model=TargetResponse,
    status_code=201,
    summary="Register a scan target",
    description=(
        "Validates format and applies the SSRF/scope guard (ThreatModel.md): "
        "private/loopback/link-local/multicast/reserved ranges and cloud metadata "
        "endpoints are rejected, and domains are resolved and re-checked against "
        "the same blocklist. Resubmitting an existing (value, target_type) pair "
        "returns the existing row rather than creating a duplicate."
    ),
    responses={
        403: {"description": "Target is in a disallowed IP range or resolves to one."},
        422: {"description": "Value is not a valid domain/IP, or doesn't match the declared target_type."},
    },
)
async def create_target(
    body: TargetCreateRequest,
    user: User = Depends(get_current_user),
    repo: TargetRepository = Depends(get_target_repository),
) -> TargetResponse:
    validated = await validate_target_submission(body.value)

    if validated.target_type.value != body.target_type.value:
        raise ValidationAppException(
            f"'{body.value}' looks like a {validated.target_type.value}, "
            f"not a {body.target_type.value}.",
            details=[{"field": "target_type", "issue": f"expected {validated.target_type.value}, got {body.target_type.value}"}],
        )

    existing = await repo.get_by_value_and_type(
        validated.value, validated.target_type.value, created_by=user.id
    )
    if existing is not None:
        return TargetResponse(
            id=existing.id,
            value=existing.value,
            target_type=existing.target_type,
            created_at=existing.created_at,
        )

    target = await repo.add(
        Target(value=validated.value, target_type=validated.target_type.value, created_by=user.id)
    )
    await repo.session.commit()

    return TargetResponse(
        id=target.id, value=target.value, target_type=target.target_type, created_at=target.created_at
    )


@router.get("", response_model=PaginatedResponse[TargetResponse], summary="List targets")
async def list_targets(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    user: User = Depends(get_current_user),
    repo: TargetRepository = Depends(get_target_repository),
) -> PaginatedResponse[TargetResponse]:
    owner = None if role_has_permission(user.role, Permission.VIEW_ALL_TARGETS) else user.id
    targets, total = await repo.list_paginated(page=page, page_size=page_size, created_by=owner)
    items = [
        TargetResponse(id=t.id, value=t.value, target_type=t.target_type, created_at=t.created_at)
        for t in targets
    ]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


@router.get(
    "/{target_id}",
    response_model=TargetResponse,
    summary="Get a target by id",
    responses={404: {"description": "Target not found."}},
)
async def get_target(
    target_id: uuid.UUID,
    user: User = Depends(get_current_user),
    repo: TargetRepository = Depends(get_target_repository),
) -> TargetResponse:
    target = await repo.get_by_id(target_id)
    if target is None:
        raise NotFoundError(f"Target {target_id} was not found.")
    if target.created_by != user.id and not role_has_permission(user.role, Permission.VIEW_ALL_TARGETS):
        raise NotFoundError(f"Target {target_id} was not found.")
    return TargetResponse(
        id=target.id, value=target.value, target_type=target.target_type, created_at=target.created_at
    )
