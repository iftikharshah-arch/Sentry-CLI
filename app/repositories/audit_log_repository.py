"""
Audit log repository -- all `audit_logs` table access goes through
here.

Append-only by design (IAM_AND_RBAC.md §4): this repository exposes
`add` and read methods only. There is deliberately no `update` or
`delete` here, unlike other repositories -- an audit trail that can be
edited or removed after the fact isn't an audit trail.
"""

import uuid
from datetime import datetime

from sqlalchemy import func, select

from app.models.audit_log import AuditLog
from app.repositories.base import BaseRepository


class AuditLogRepository(BaseRepository[AuditLog]):
    model = AuditLog

    async def list_paginated(
        self,
        *,
        page: int,
        page_size: int,
        action_filter: str | None = None,
        actor_user_id: uuid.UUID | None = None,
        target_user_id: uuid.UUID | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> tuple[list[AuditLog], int]:
        query = select(AuditLog)
        count_query = select(func.count()).select_from(AuditLog)

        if action_filter is not None:
            query = query.where(AuditLog.action == action_filter)
            count_query = count_query.where(AuditLog.action == action_filter)
        if actor_user_id is not None:
            query = query.where(AuditLog.actor_user_id == actor_user_id)
            count_query = count_query.where(AuditLog.actor_user_id == actor_user_id)
        if target_user_id is not None:
            query = query.where(AuditLog.target_user_id == target_user_id)
            count_query = count_query.where(AuditLog.target_user_id == target_user_id)
        if since is not None:
            query = query.where(AuditLog.created_at >= since)
            count_query = count_query.where(AuditLog.created_at >= since)
        if until is not None:
            query = query.where(AuditLog.created_at <= until)
            count_query = count_query.where(AuditLog.created_at <= until)

        query = query.order_by(AuditLog.created_at.desc()).offset((page - 1) * page_size).limit(page_size)

        total = (await self.session.execute(count_query)).scalar_one()
        result = await self.session.execute(query)
        return list(result.scalars().all()), total
