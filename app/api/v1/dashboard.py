"""
Dashboard routes -- API_CONTRACTS.md section 7.
"""

import asyncio
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.exceptions import ValidationAppException
from app.db.session import get_db_session, get_session_factory
from app.models.user import User
from app.repositories.asset_repository import AssetRepository
from app.repositories.dashboard_repository import DashboardRepository
from app.repositories.scan_profile_repository import ScanProfileRepository
from app.repositories.schedule_repository import ScheduleRepository
from app.schemas.asset import AssetSummaryResponse
from app.schemas.dashboard import (
    DashboardSummaryResponse,
    RecentActivityEntry,
    RiskTrendPoint,
    RiskTrendsResponse,
    SeverityDistribution,
)
from app.schemas.scan import ScanSummaryResponse
from app.schemas.scan_profile import ProfileUsageEntry
from app.schemas.schedule import ScheduleSummaryResponse
from app.security.dependencies import get_current_user
from app.security.roles import Permission, role_has_permission

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get(
    "/summary",
    response_model=DashboardSummaryResponse,
    summary="Dashboard summary",
    description=(
        "Aggregate view: recent scans, total scan count, average risk score (0-10 scale), "
        "severity distribution across all findings, open port count on the most recent scan, "
        "recent completion activity, average scan duration, and the technology name most "
        "often associated with findings (see DashboardRepository.average_scan_time_seconds / "
        ".most_vulnerable_technology for exact definitions -- no upstream spec exists for "
        "either field, so both are documented in-code rather than assumed). A caller without "
        "the `view_all_scans` permission (IAM_AND_RBAC.md) -- e.g. Standard User -- sees these "
        "aggregates scoped to scans they created, not org-wide totals; same visibility rule "
        "as GET /scans."
    ),
)
async def get_dashboard_summary(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
    session_factory: async_sessionmaker[AsyncSession] = Depends(get_session_factory),
) -> DashboardSummaryResponse:
    owner_id = None if role_has_permission(user.role, Permission.VIEW_ALL_SCANS) else user.id

    # Perf pass (Claude B): these 8 calls are fully independent
    # aggregate reads (no call depends on another's result), but were
    # previously awaited one at a time on a single shared AsyncSession,
    # i.e. 8 sequential DB round trips per dashboard load. A single
    # AsyncSession can't run concurrent queries (SQLAlchemy raises
    # InvalidRequestError if you try), so true parallelism needs
    # separate sessions -- each of the 7 background queries below gets
    # its own short-lived session from the pool (bumped to
    # accommodate this, see settings.py) and all 8 run concurrently via
    # asyncio.gather. Same repository methods, same SQL, same request/
    # response contract -- only the transport (1 session x 8 sequential
    # round trips -> 8 sessions x 1 concurrent round trip each) changed.
    async def _run(coro_factory):
        async with session_factory() as bg_session:
            return await coro_factory(DashboardRepository(bg_session))

    async def _run_asset(coro_factory):
        async with session_factory() as bg_session:
            return await coro_factory(AssetRepository(bg_session))

    async def _run_schedule(coro_factory):
        async with session_factory() as bg_session:
            return await coro_factory(ScheduleRepository(bg_session))

    async def _run_profile(coro_factory):
        async with session_factory() as bg_session:
            return await coro_factory(ScanProfileRepository(bg_session))

    now = datetime.now(timezone.utc)

    (
        recent_scans,
        total,
        avg_score,
        severity_dist,
        open_ports,
        activity,
        avg_scan_time,
        top_technology,
        saved_assets_count,
        favorite_assets,
        scheduled_scans_upcoming,
        scheduled_scans_next,
        most_used_profiles,
    ) = await asyncio.gather(
        DashboardRepository(session).recent_scans(owner_id=owner_id),
        _run(lambda r: r.total_scans(owner_id=owner_id)),
        _run(lambda r: r.average_risk_score(owner_id=owner_id)),
        _run(lambda r: r.severity_distribution(owner_id=owner_id)),
        _run(lambda r: r.open_ports_last_scan(owner_id=owner_id)),
        _run(lambda r: r.recent_activity(owner_id=owner_id)),
        _run(lambda r: r.average_scan_time_seconds(owner_id=owner_id)),
        _run(lambda r: r.most_vulnerable_technology(owner_id=owner_id)),
        # Phase 2 additions (Claude B) -- docs/DASHBOARD_ADDITIONS_API_CONTRACT.md.
        # Same short-lived-session-per-query pattern as the 7 above.
        # NOTE: this brings a single dashboard load to 13 concurrent
        # short-lived sessions (was 8) -- flagged in
        # DASHBOARD_ADDITIONS_API_CONTRACT.md's own "Performance note"
        # ahead of time; DATABASE_POOL_SIZE/MAX_OVERFLOW (settings.py)
        # may need another look under real concurrent load.
        _run_asset(lambda r: r.count_active(owner_id)),
        _run_asset(lambda r: r.favorites(owner_id)),
        _run_schedule(lambda r: r.count_upcoming(owner_id, now=now)),
        _run_schedule(lambda r: r.next_upcoming(owner_id, now=now)),
        _run_profile(lambda r: r.usage_counts(owner_id)),
    )

    return DashboardSummaryResponse(
        recent_scans=[
            ScanSummaryResponse(
                id=s.id, target_id=s.target_id, target_value=s.target.value, name=s.name,
                port_scan_mode=s.port_scan_mode, status=s.status,
                progress_percentage=s.progress_percentage, created_at=s.created_at,
                created_by=s.created_by, scheduled_at=s.scheduled_at,
            )
            for s in recent_scans
        ],
        total_scans=total,
        average_risk_score=avg_score,
        severity_distribution=SeverityDistribution(**severity_dist),
        open_ports_last_scan=open_ports,
        recent_activity=[RecentActivityEntry(**a) for a in activity],
        average_scan_time_seconds=avg_scan_time,
        most_vulnerable_technology=top_technology,
        saved_assets_count=saved_assets_count,
        favorite_assets=[
            AssetSummaryResponse(id=a.id, name=a.name, target_value=a.target.value, environment=a.environment)
            for a in favorite_assets
        ],
        scheduled_scans_upcoming=scheduled_scans_upcoming,
        scheduled_scans_next=(
            ScheduleSummaryResponse(
                id=scheduled_scans_next.id,
                asset_name=scheduled_scans_next.asset.name,
                run_at=scheduled_scans_next.run_at,
                recurrence_type=scheduled_scans_next.recurrence_type,
            )
            if scheduled_scans_next is not None
            else None
        ),
        most_used_profiles=[
            ProfileUsageEntry(profile_id=pid, profile_name=pname, scan_count=count)
            for pid, pname, count in most_used_profiles
        ],
    )


@router.get(
    "/risk-trends",
    response_model=RiskTrendsResponse,
    summary="Risk score trend over time",
    description=(
        "Same `view_all_scans`-gated scoping as GET /dashboard/summary -- a caller without "
        "it only sees the trend over scans they created."
    ),
    responses={422: {"description": "Invalid range format."}},
)
async def get_risk_trends(
    range: str = Query(default="30d", description="Lookback window, e.g. '30d', '7d', '90d'."),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> RiskTrendsResponse:
    days = _parse_range(range)
    since = (datetime.now(timezone.utc) - timedelta(days=days)).date()

    repo = DashboardRepository(session)
    owner_id = None if role_has_permission(user.role, Permission.VIEW_ALL_SCANS) else user.id
    points = await repo.risk_trend_points(since=since, owner_id=owner_id)

    return RiskTrendsResponse(points=[RiskTrendPoint(**p) for p in points])


def _parse_range(range_str: str) -> int:
    """
    API_CONTRACTS.md section 7's only example is "30d" -- accepting
    the general "<N>d" pattern rather than hardcoding 30 as the only
    valid value, since the query param clearly implies a variable
    window even though only one example is shown.
    """
    if not range_str.endswith("d"):
        raise ValidationAppException(
            f"Unsupported range format '{range_str}'.",
            details=[{"field": "range", "issue": "must be in the form '<N>d', e.g. '30d'"}],
        )
    try:
        days = int(range_str[:-1])
    except ValueError:
        raise ValidationAppException(
            f"Unsupported range format '{range_str}'.",
            details=[{"field": "range", "issue": "must be in the form '<N>d', e.g. '30d'"}],
        )
    if days <= 0:
        raise ValidationAppException(
            f"Invalid range '{range_str}'.",
            details=[{"field": "range", "issue": "must be a positive number of days"}],
        )
    return days
