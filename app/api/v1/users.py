"""
User management routes -- POST/GET /api/v1/users, GET/PATCH/DELETE
/api/v1/users/{id}, plus dedicated sub-actions for role/activation/
password (IAM_AND_RBAC.md §3, each has different permission and audit
semantics from a plain profile edit, hence separate endpoints rather
than one big PATCH).

Every route here requires Permission.MANAGE_USERS -- per the role
matrix in app/security/roles.py, that's Super Admin only. `GET /users`
and `GET /users/{id}` are intentionally also gated behind
MANAGE_USERS, not just authentication -- a Security Analyst or Auditor
has no legitimate need to browse the full user list through this
endpoint (Auditor's oversight need is served by the audit log itself,
not by a user directory).
"""

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundError
from app.db.session import get_db_session
from app.models.user import User
from app.repositories.audit_log_repository import AuditLogRepository
from app.repositories.user_repository import UserRepository
from app.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, PaginatedResponse
from app.schemas.user import (
    AssignRoleRequest,
    ResetPasswordResponse,
    UserCreateRequest,
    UserResponse,
    UserUpdateRequest,
)
from app.security.dependencies import require_permission
from app.security.roles import Permission
from app.services.user_management_service import UserManagementService

router = APIRouter(prefix="/users", tags=["users"])


def get_user_management_service(session: AsyncSession = Depends(get_db_session)) -> UserManagementService:
    return UserManagementService(
        user_repo=UserRepository(session),
        audit_log_repo=AuditLogRepository(session),
    )


def _to_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        must_change_password=user.must_change_password,
        created_at=user.created_at,
        updated_at=user.updated_at,
        last_login_at=user.last_login_at,
    )


@router.post(
    "",
    response_model=UserResponse,
    status_code=201,
    summary="Create a user",
    dependencies=[Depends(require_permission(Permission.MANAGE_USERS))],
    responses={409: {"description": "Username or email already exists."}},
)
async def create_user(
    body: UserCreateRequest,
    actor: User = Depends(require_permission(Permission.MANAGE_USERS)),
    service: UserManagementService = Depends(get_user_management_service),
) -> UserResponse:
    user = await service.create_user(
        actor=actor,
        username=body.username,
        email=body.email,
        password=body.password,
        role=body.role,
        full_name=body.full_name,
    )
    return _to_response(user)


@router.get(
    "",
    response_model=PaginatedResponse[UserResponse],
    summary="List users",
    dependencies=[Depends(require_permission(Permission.MANAGE_USERS))],
)
async def list_users(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    role: str | None = Query(default=None),
    is_active: bool | None = Query(default=None),
    search: str | None = Query(default=None, description="Matches username or email, substring, case-insensitive."),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedResponse[UserResponse]:
    repo = UserRepository(session)
    users, total = await repo.list_paginated(
        page=page, page_size=page_size, role_filter=role, is_active_filter=is_active, search=search
    )
    return PaginatedResponse.build(
        [_to_response(u) for u in users], page=page, page_size=page_size, total_items=total
    )


@router.get(
    "/{user_id}",
    response_model=UserResponse,
    summary="Get a user by id",
    dependencies=[Depends(require_permission(Permission.MANAGE_USERS))],
    responses={404: {"description": "User not found."}},
)
async def get_user(
    user_id: uuid.UUID,
    session: AsyncSession = Depends(get_db_session),
) -> UserResponse:
    user = await UserRepository(session).get_by_id(user_id)
    if user is None:
        raise NotFoundError("User not found.")
    return _to_response(user)


@router.patch(
    "/{user_id}",
    response_model=UserResponse,
    summary="Update a user's profile (email/full name only)",
    dependencies=[Depends(require_permission(Permission.MANAGE_USERS))],
    responses={404: {"description": "User not found."}, 409: {"description": "Email already registered."}},
)
async def update_user(
    user_id: uuid.UUID,
    body: UserUpdateRequest,
    actor: User = Depends(require_permission(Permission.MANAGE_USERS)),
    service: UserManagementService = Depends(get_user_management_service),
) -> UserResponse:
    user = await service.update_profile(
        actor=actor, user_id=user_id, email=body.email, full_name=body.full_name
    )
    return _to_response(user)


@router.delete(
    "/{user_id}",
    status_code=204,
    summary="Permanently delete a user",
    dependencies=[Depends(require_permission(Permission.MANAGE_USERS))],
    responses={
        404: {"description": "User not found."},
        409: {
            "description": (
                "User has scan/target/report history and cannot be hard-deleted, "
                "or is the last active Super Admin. Disable the account instead."
            )
        },
    },
)
async def delete_user(
    user_id: uuid.UUID,
    actor: User = Depends(require_permission(Permission.MANAGE_USERS)),
    service: UserManagementService = Depends(get_user_management_service),
) -> None:
    await service.delete_user(actor=actor, user_id=user_id)


@router.post(
    "/{user_id}/disable",
    response_model=UserResponse,
    summary="Disable a user's account",
    dependencies=[Depends(require_permission(Permission.MANAGE_USERS))],
    responses={
        404: {"description": "User not found."},
        409: {"description": "Cannot disable the last active Super Admin."},
    },
)
async def disable_user(
    user_id: uuid.UUID,
    actor: User = Depends(require_permission(Permission.MANAGE_USERS)),
    service: UserManagementService = Depends(get_user_management_service),
) -> UserResponse:
    user = await service.disable_user(actor=actor, user_id=user_id)
    return _to_response(user)


@router.post(
    "/{user_id}/enable",
    response_model=UserResponse,
    summary="Re-enable a disabled user's account",
    dependencies=[Depends(require_permission(Permission.MANAGE_USERS))],
    responses={404: {"description": "User not found."}},
)
async def enable_user(
    user_id: uuid.UUID,
    actor: User = Depends(require_permission(Permission.MANAGE_USERS)),
    service: UserManagementService = Depends(get_user_management_service),
) -> UserResponse:
    user = await service.enable_user(actor=actor, user_id=user_id)
    return _to_response(user)


@router.patch(
    "/{user_id}/role",
    response_model=UserResponse,
    summary="Assign a new role to a user",
    dependencies=[Depends(require_permission(Permission.MANAGE_USERS))],
    responses={
        404: {"description": "User not found."},
        409: {"description": "Cannot change the role of the last active Super Admin."},
        422: {"description": "Not a valid role."},
    },
)
async def assign_role(
    user_id: uuid.UUID,
    body: AssignRoleRequest,
    actor: User = Depends(require_permission(Permission.MANAGE_USERS)),
    service: UserManagementService = Depends(get_user_management_service),
) -> UserResponse:
    user = await service.assign_role(actor=actor, user_id=user_id, role=body.role)
    return _to_response(user)


@router.post(
    "/{user_id}/reset-password",
    response_model=ResetPasswordResponse,
    summary="Reset a user's password to a new temporary value",
    dependencies=[Depends(require_permission(Permission.MANAGE_USERS))],
    description=(
        "Generates a new temporary password and returns it once, in the response "
        "body only -- it is never emailed (no notification service exists in this "
        "stack) and never logged. The calling admin is responsible for relaying it "
        "to the user out-of-band."
    ),
    responses={404: {"description": "User not found."}},
)
async def reset_password(
    user_id: uuid.UUID,
    actor: User = Depends(require_permission(Permission.MANAGE_USERS)),
    service: UserManagementService = Depends(get_user_management_service),
) -> ResetPasswordResponse:
    user, temporary_password = await service.reset_password(actor=actor, user_id=user_id)
    return ResetPasswordResponse(user_id=user.id, temporary_password=temporary_password)
