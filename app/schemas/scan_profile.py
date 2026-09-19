"""Scan Profile schemas -- docs/SCAN_PROFILE_API_CONTRACT.md is the
binding contract (also delivered separately to Claude C)."""

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class ProfileSettingsPayload(BaseModel):
    port_scan_ports: list[int] | None = None
    directory_wordlist: str | None = None
    concurrency_override: int | None = None


class ScanProfileCreateRequest(BaseModel):
    name: str
    description: str | None = None
    module_keys: list[str] = Field(min_length=1)
    settings: ProfileSettingsPayload = Field(default_factory=ProfileSettingsPayload)


class ScanProfileUpdateRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    module_keys: list[str] | None = None
    settings: ProfileSettingsPayload | None = None


class ScanProfileCloneRequest(BaseModel):
    name: str


class ScanProfileResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str | None
    is_builtin: bool
    owner_id: uuid.UUID | None
    module_keys: list[str]
    settings: ProfileSettingsPayload
    created_at: datetime
    updated_at: datetime


class ScanProfileExport(BaseModel):
    """Portable definition -- deliberately excludes id/owner_id/timestamps,
    per docs/SCAN_PROFILE_API_CONTRACT.md's export/import section."""

    format_version: int = 1
    name: str
    description: str | None
    module_keys: list[str]
    settings: ProfileSettingsPayload


# Small, dashboard-facing summary shape -- see
# docs/DASHBOARD_ADDITIONS_API_CONTRACT.md.
class ProfileUsageEntry(BaseModel):
    profile_id: uuid.UUID
    profile_name: str
    scan_count: int
