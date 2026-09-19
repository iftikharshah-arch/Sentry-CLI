"""
Dashboard repository -- aggregate queries backing API_CONTRACTS.md
section 7. Not a per-table repository like the others (no single
"dashboard" table) -- this is the query layer for cross-table
aggregates, kept separate from ScanRepository/FindingRepository so
those stay focused on their own entities.

Every method takes an optional `owner_id` (IAM_AND_RBAC.md's visibility
rule, same as ScanRepository.list_paginated's `created_by` filter):
`None` means unrestricted (the caller holds `view_all_scans`), a UUID
restricts every aggregate to that caller's own scans. This was
previously missing entirely -- every method queried org-wide with no
scoping at all, meaning a Standard User's dashboard showed totals,
severity distribution, and recent activity across every user's scans,
not just their own.
"""

import uuid
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.finding import Finding
from app.models.scan import Scan
from app.models.scan_module import ScanModule

_RECENT_SCANS_LIMIT = 5
_RECENT_ACTIVITY_LIMIT = 10
_SEVERITIES = ["critical", "high", "medium", "low", "info"]


class DashboardRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def total_scans(self, *, owner_id: uuid.UUID | None = None) -> int:
        query = select(func.count()).select_from(Scan)
        if owner_id is not None:
            query = query.where(Scan.created_by == owner_id)
        result = await self.session.execute(query)
        return result.scalar_one()

    async def average_risk_score(self, *, owner_id: uuid.UUID | None = None) -> float | None:
        query = select(func.avg(Scan.overall_risk_score)).where(Scan.overall_risk_score.is_not(None))
        if owner_id is not None:
            query = query.where(Scan.created_by == owner_id)
        result = await self.session.execute(query)
        avg = result.scalar_one()
        return round(float(avg), 1) if avg is not None else None

    async def severity_distribution(self, *, owner_id: uuid.UUID | None = None) -> dict[str, int]:
        query = select(Finding.severity, func.count()).group_by(Finding.severity)
        if owner_id is not None:
            # Finding has no owner column of its own -- scoped via its
            # parent Scan, same as every other owner_id filter here.
            query = query.join(Scan, Scan.id == Finding.scan_id).where(Scan.created_by == owner_id)
        result = await self.session.execute(query)
        counts = {severity: 0 for severity in _SEVERITIES}
        for severity, count in result.all():
            if severity in counts:
                counts[severity] = count
        return counts

    async def open_ports_last_scan(self, *, owner_id: uuid.UUID | None = None) -> int:
        """
        Port count from the most recently COMPLETED scan's port_scanner
        module. SELF-REVIEW CORRECTION (earlier pass): this used to
        order by scan *creation* time instead -- that would make the
        number flicker to 0 the instant a new scan started (before its
        port_scanner module has run), hiding genuinely useful data from
        the previous completed scan. "Last scan" read here as "last
        completed scan," which is what a dashboard viewer actually wants.

        PERFORMANCE PASS FIX: this used to be two sequential queries
        (find the latest scan id, then separately look up its
        port_scanner module). Combined into one query via a join --
        this runs on every dashboard load, so the extra round-trip
        wasn't free, even though the absolute cost was small.
        """
        query = (
            select(ScanModule.raw_data)
            .join(Scan, Scan.id == ScanModule.scan_id)
            .where(
                Scan.completed_at.is_not(None),
                ScanModule.module_name == "port_scanner",
            )
        )
        if owner_id is not None:
            query = query.where(Scan.created_by == owner_id)
        query = query.order_by(Scan.completed_at.desc()).limit(1)

        result = await self.session.execute(query)
        raw_data = result.scalar_one_or_none()
        if not raw_data:
            return 0
        return len(raw_data.get("open_ports", []))

    async def recent_scans(self, *, owner_id: uuid.UUID | None = None) -> list[Scan]:
        query = select(Scan).options(selectinload(Scan.target))
        if owner_id is not None:
            query = query.where(Scan.created_by == owner_id)
        query = query.order_by(Scan.created_at.desc()).limit(_RECENT_SCANS_LIMIT)
        result = await self.session.execute(query)
        return list(result.scalars().all())

    async def recent_activity(self, *, owner_id: uuid.UUID | None = None) -> list[dict]:
        """
        REPORT_SPECIFICATION.md's sibling doc (API_CONTRACTS.md
        section 7) shows one activity type in its example
        ("scan_completed") and doesn't enumerate a full type list.
        Only emitting "scan_completed" here (for scans with a non-null
        completed_at), since that's the only type the spec actually
        shows -- not inventing additional activity types (e.g.
        "scan_started", "scan_cancelled") that aren't in the example.
        """
        query = select(Scan.id, Scan.completed_at).where(Scan.completed_at.is_not(None))
        if owner_id is not None:
            query = query.where(Scan.created_by == owner_id)
        query = query.order_by(Scan.completed_at.desc()).limit(_RECENT_ACTIVITY_LIMIT)

        result = await self.session.execute(query)
        return [
            {"type": "scan_completed", "scan_id": scan_id, "timestamp": completed_at}
            for scan_id, completed_at in result.all()
        ]

    async def risk_trend_points(self, *, since: date, owner_id: uuid.UUID | None = None) -> list[dict]:
        """
        Daily average overall_risk_score for scans completed on or
        after `since`, grouped by completion date. Scans with a NULL
        overall_risk_score are excluded from the average (consistent
        with average_risk_score() above) rather than counted as 0,
        which would incorrectly drag the average down for days where
        risk scoring simply hasn't run yet on some scans.
        """
        query = (
            select(
                func.date(Scan.completed_at).label("day"),
                func.avg(Scan.overall_risk_score).label("avg_score"),
            )
            .where(Scan.completed_at.is_not(None), Scan.overall_risk_score.is_not(None))
            .where(Scan.completed_at >= since)
        )
        if owner_id is not None:
            query = query.where(Scan.created_by == owner_id)
        query = query.group_by(func.date(Scan.completed_at)).order_by(func.date(Scan.completed_at))

        result = await self.session.execute(query)
        return [{"date": day, "average_risk_score": round(float(avg), 1)} for day, avg in result.all()]

    async def average_scan_time_seconds(self, *, owner_id: uuid.UUID | None = None) -> float | None:
        """
        NO EXISTING SPEC FOUND for this field anywhere in this repo
        (API_CONTRACTS.md, referenced throughout this file's own
        docstrings, isn't actually present as a file here -- same gap
        noted in CLAUDE5_REMAINING_GAPS_FOLLOWUP.md). Definition used:
        average of (completed_at - created_at) in seconds, across
        every scan with a non-null completed_at -- deliberately the
        SAME completion filter already used by recent_activity() and
        risk_trend_points() above (no additional status filter), for
        consistency with this file's existing convention rather than
        inventing a different completion criterion (e.g. excluding
        CANCELLED/FAILED scans) just for this one field. If the real
        spec defines this differently (e.g. COMPLETED only), this is
        a one-line change to the .where() clause below.
        """
        query = select(Scan.created_at, Scan.completed_at).where(Scan.completed_at.is_not(None))
        if owner_id is not None:
            query = query.where(Scan.created_by == owner_id)

        result = await self.session.execute(query)
        rows = result.all()
        if not rows:
            return None
        durations = [(completed_at - created_at).total_seconds() for created_at, completed_at in rows]
        return round(sum(durations) / len(durations), 1)

    async def most_vulnerable_technology(self, *, owner_id: uuid.UUID | None = None) -> str | None:
        """
        NO EXISTING SPEC FOUND for this field either -- same situation
        as average_scan_time_seconds() above. Definition used: across
        every in-scope scan, sum the finding count of every scan a
        given technology name was detected in (technology_scanner's
        raw_data["technologies"], already used the same way by
        technology_scanner itself -- see that module's docstring), and
        return the name with the highest total.

        Deliberately NOT severity-weighted: "most vulnerable" could
        reasonably mean "highest total finding count," "highest count
        of critical/high findings specifically," or "highest average
        risk score among scans it appears in" -- all defensible, none
        specified anywhere. Went with the simplest, most literal
        reading (total finding count) rather than inventing a specific
        weighting scheme. Ties broken alphabetically by name for
        determinism. Returns None if no scan in scope has both
        findings and detected technologies.
        """
        finding_counts_query = select(Finding.scan_id, func.count().label("finding_count")).group_by(Finding.scan_id)
        if owner_id is not None:
            finding_counts_query = finding_counts_query.join(Scan, Scan.id == Finding.scan_id).where(
                Scan.created_by == owner_id
            )
        finding_counts_result = await self.session.execute(finding_counts_query)
        finding_counts: dict[uuid.UUID, int] = dict(finding_counts_result.all())
        if not finding_counts:
            return None

        tech_result = await self.session.execute(
            select(ScanModule.scan_id, ScanModule.raw_data).where(
                ScanModule.module_name == "technology_scanner",
                ScanModule.scan_id.in_(finding_counts.keys()),
            )
        )

        totals: dict[str, int] = {}
        for scan_id, raw_data in tech_result.all():
            count = finding_counts.get(scan_id)
            if not count or not raw_data:
                continue
            for tech in raw_data.get("technologies", []):
                name = tech.get("name")
                if name:
                    totals[name] = totals.get(name, 0) + count

        if not totals:
            return None
        return max(sorted(totals), key=lambda name: totals[name])
