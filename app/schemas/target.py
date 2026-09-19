"""Target schemas -- API_CONTRACTS.md section 2, field names/types are binding."""

import uuid
from datetime import datetime

from pydantic import BaseModel

from app.engine.security.target_validation import TargetType


class TargetCreateRequest(BaseModel):
    value: str
    target_type: TargetType


class TargetResponse(BaseModel):
    id: uuid.UUID
    value: str
    target_type: TargetType
    created_at: datetime
