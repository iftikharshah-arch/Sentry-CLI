"""
Audit log routes -- GET /api/v1/audit-logs.

Read-only by design, matching AuditLogRepository/AuditLog itself
(IAM_AND_RBAC.md §4): there is no create/update/delete route here,
because audit events are only ever written as a side effect of the
action they record (see AuthService, UserManagementService), never
directly by a client.

Permission.VIEW_AUDIT_LOG is granted to Super Admin and Auditor only,
per the role matrix in app/security/roles.py.
"""

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db_session
from app.repositories.audit_log_repository import AuditLogRepository
from app.schemas.audit_log import AuditLogResponse
from app.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, PaginatedResponse
from app.security.dependencies import require_permission
from app.security.roles import Permission

router = APIRouter(prefix="/audit-logs", tags=["audit-logs"])


@router.get(
    "",
    response_model=PaginatedResponse[AuditLogResponse],
    summary="List audit log entries",
    dependencies=[Depends(require_permission(Permission.VIEW_AUDIT_LOG))],
)
async def list_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    action: str | None = Query(default=None, description="Exact action name, e.g. 'user.role_changed'."),
    actor_user_id: uuid.UUID | None = Query(default=None),
    target_user_id: uuid.UUID | None = Query(default=None),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedResponse[AuditLogResponse]:
    repo = AuditLogRepository(session)
    logs, total = await repo.list_paginated(
        page=page,
        page_size=page_size,
        action_filter=action,
        actor_user_id=actor_user_id,
        target_user_id=target_user_id,
        since=since,
        until=until,
    )
    items = [
        AuditLogResponse(
            id=log.id,
            actor_user_id=log.actor_user_id,
            action=log.action,
            target_user_id=log.target_user_id,
            resource_type=log.resource_type,
            resource_id=log.resource_id,
            ip_address=log.ip_address,
            user_agent=log.user_agent,
            event_metadata=log.event_metadata,
            created_at=log.created_at,
        )
        for log in logs
    ]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)
