"""Audit log schemas -- IAM_AND_RBAC.md §4."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel


class AuditLogResponse(BaseModel):
    id: uuid.UUID
    actor_user_id: uuid.UUID | None
    action: str
    target_user_id: uuid.UUID | None
    resource_type: str | None
    resource_id: str | None
    ip_address: str | None
    user_agent: str | None
    event_metadata: dict[str, Any] | None
    created_at: datetime
