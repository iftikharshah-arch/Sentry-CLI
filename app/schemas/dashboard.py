"""Dashboard schemas -- API_CONTRACTS.md section 7."""

import uuid
from datetime import date, datetime

from pydantic import BaseModel

from app.schemas.asset import AssetSummaryResponse
from app.schemas.scan import ScanSummaryResponse
from app.schemas.scan_profile import ProfileUsageEntry
from app.schemas.schedule import ScheduleSummaryResponse


class SeverityDistribution(BaseModel):
    critical: int
    high: int
    medium: int
    low: int
    info: int


class RecentActivityEntry(BaseModel):
    type: str
    scan_id: uuid.UUID
    timestamp: datetime


class DashboardSummaryResponse(BaseModel):
    recent_scans: list[ScanSummaryResponse]
    total_scans: int
    average_risk_score: float | None
    severity_distribution: SeverityDistribution
    open_ports_last_scan: int
    recent_activity: list[RecentActivityEntry]
    average_scan_time_seconds: float | None
    most_vulnerable_technology: str | None
    # Phase 2 additions (Claude B) -- docs/DASHBOARD_ADDITIONS_API_CONTRACT.md.
    # Re-applied this round: this whole block was present in an earlier
    # delivery but the submission that fed v6/v7/v8's lineage branched
    # before it landed, so it silently dropped out. favorite_assets'
    # ordering now backed by a real favorited_at column (migration
    # 0010) instead of the updated_at proxy that round had flagged as
    # imprecise.
    saved_assets_count: int
    favorite_assets: list[AssetSummaryResponse]
    scheduled_scans_upcoming: int
    scheduled_scans_next: ScheduleSummaryResponse | None
    most_used_profiles: list[ProfileUsageEntry]


class RiskTrendPoint(BaseModel):
    date: date
    average_risk_score: float


class RiskTrendsResponse(BaseModel):
    points: list[RiskTrendPoint]
