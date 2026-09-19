"""Asset schemas -- docs/ASSET_API_CONTRACT.md is the binding contract
(also delivered separately to Claude C); field names/shapes here must
match that doc exactly."""

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class AssetTagResponse(BaseModel):
    id: uuid.UUID
    name: str
    color: str | None = None


class AssetGroupResponse(BaseModel):
    id: uuid.UUID
    name: str


class AssetCreateRequest(BaseModel):
    target_id: uuid.UUID
    name: str | None = None
    environment: str | None = None
    group_ids: list[uuid.UUID] = Field(default_factory=list)
    tag_ids: list[uuid.UUID] = Field(default_factory=list)


class AssetUpdateRequest(BaseModel):
    name: str | None = None
    environment: str | None = None
    group_ids: list[uuid.UUID] | None = None
    tag_ids: list[uuid.UUID] | None = None


class AssetResponse(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    target_value: str
    name: str
    owner_id: uuid.UUID
    environment: str | None
    is_favorite: bool
    is_archived: bool
    tags: list[AssetTagResponse]
    groups: list[AssetGroupResponse]
    created_at: datetime
    updated_at: datetime


class AssetNoteResponse(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    author_id: uuid.UUID
    author_username: str
    body: str
    created_at: datetime


class AssetHistoryResponse(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    event_type: str
    detail: str | None
    actor_id: uuid.UUID
    created_at: datetime


class AssetDetailResponse(AssetResponse):
    notes: list[AssetNoteResponse]
    recent_history: list[AssetHistoryResponse]


class AssetNoteCreateRequest(BaseModel):
    body: str


class AssetGroupCreateRequest(BaseModel):
    name: str
    description: str | None = None


class AssetGroupUpdateRequest(BaseModel):
    name: str | None = None
    description: str | None = None


class AssetGroupDetailResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str | None
    asset_count: int
    created_at: datetime


class AssetTagCreateRequest(BaseModel):
    name: str
    color: str | None = None


class AssetTagDetailResponse(BaseModel):
    id: uuid.UUID
    name: str
    color: str | None
    asset_count: int


# Small, dashboard-facing summary shape -- kept here rather than in
# app/schemas/dashboard.py since it's Asset-domain data; imported from
# there per docs/DASHBOARD_ADDITIONS_API_CONTRACT.md.
class AssetSummaryResponse(BaseModel):
    id: uuid.UUID
    name: str
    target_value: str
    environment: str | None
