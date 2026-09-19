"""Schedule schemas -- docs/SCHEDULING_API_CONTRACT.md is the binding
contract (also delivered separately to Claude C)."""

import uuid
from datetime import datetime

from pydantic import BaseModel


class ScheduleCreateRequest(BaseModel):
    asset_id: uuid.UUID
    profile_id: uuid.UUID | None = None
    recurrence_type: str
    cron_expression: str | None = None
    run_at: datetime


class ScheduleUpdateRequest(BaseModel):
    profile_id: uuid.UUID | None = None
    recurrence_type: str | None = None
    cron_expression: str | None = None
    run_at: datetime | None = None


class ScheduleResponse(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    asset_name: str
    profile_id: uuid.UUID | None
    profile_name: str | None
    recurrence_type: str
    cron_expression: str | None
    run_at: datetime
    status: str
    last_run_scan_id: uuid.UUID | None
    last_run_at: datetime | None
    last_run_status: str | None
    retry_count: int
    created_at: datetime
    updated_at: datetime


class ScheduleRunHistoryEntry(BaseModel):
    scan_id: uuid.UUID
    ran_at: datetime
    status: str


class ScheduleDetailResponse(ScheduleResponse):
    run_history: list[ScheduleRunHistoryEntry]


# Small, dashboard-facing summary shape -- see
# docs/DASHBOARD_ADDITIONS_API_CONTRACT.md.
class ScheduleSummaryResponse(BaseModel):
    id: uuid.UUID
    asset_name: str
    run_at: datetime
    recurrence_type: str
