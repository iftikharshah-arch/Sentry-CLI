"""Report repository -- all `reports` table access goes through here."""

import uuid
from datetime import date, datetime, timedelta

from sqlalchemy import func, select

from app.models.finding import Finding
from app.models.report import Report
from app.models.scan import Scan
from app.models.target import Target
from app.repositories.base import BaseRepository


class ReportRepository(BaseRepository[Report]):
    model = Report

    async def get_by_scan_and_format(self, scan_id: uuid.UUID, format: str) -> Report | None:
        result = await self.session.execute(
            select(Report).where(Report.scan_id == scan_id, Report.format == format)
        )
        return result.scalar_one_or_none()

    async def upsert(self, *, scan_id: uuid.UUID, format: str, file_path: str, generated_by: uuid.UUID) -> Report:
        """
        REPORT_SPECIFICATION.md section 3: "Regenerating a report
        OVERWRITES the previous one for that scan_id + format" -- one
        row per (scan_id, format), not an append-only history.
        """
        from datetime import datetime, timezone

        existing = await self.get_by_scan_and_format(scan_id, format)
        if existing is not None:
            existing.file_path = file_path
            existing.generated_by = generated_by
            existing.generated_at = datetime.now(timezone.utc)
            await self.session.flush()
            return existing

        return await self.add(
            Report(scan_id=scan_id, format=format, file_path=file_path, generated_by=generated_by)
        )

    # --- Reports Center (dashboard/list tier) --------------------------
    #
    # Everything below backs GET /reports and GET /reports/stats/summary
    # (FINAL_POLISH_REVIEW.md item 7). Report has no owner column of its
    # own -- every owner_id scope here goes through the parent Scan, same
    # pattern DashboardRepository already uses for Finding/ScanModule.

    async def list_paginated(
        self,
        *,
        page: int,
        page_size: int,
        format_filter: str | None = None,
        search: str | None = None,
        start_date: date | None = None,
        end_date: date | None = None,
        owner_id: uuid.UUID | None = None,
        sort_descending: bool = True,
    ) -> tuple[list[tuple[Report, Scan, Target]], int]:
        """
        Returns (report, scan, target) tuples rather than bare Report
        rows -- the list view needs the scan's target value/type and
        status on every row (REPORT_SPECIFICATION.md-adjacent Reports
        Center request: "search/filters/metadata display"), and doing
        that via a join here is one query instead of N+1 lookups from
        the route layer.
        """
        query = (
            select(Report, Scan, Target)
            .join(Scan, Scan.id == Report.scan_id)
            .join(Target, Target.id == Scan.target_id)
        )
        count_query = (
            select(func.count())
            .select_from(Report)
            .join(Scan, Scan.id == Report.scan_id)
            .join(Target, Target.id == Scan.target_id)
        )

        if format_filter is not None:
            query = query.where(Report.format == format_filter)
            count_query = count_query.where(Report.format == format_filter)
        if owner_id is not None:
            query = query.where(Scan.created_by == owner_id)
            count_query = count_query.where(Scan.created_by == owner_id)
        if search:
            # Case-insensitive substring match against the scanned
            # target's value -- the only thing a report list row shows
            # that a caller would plausibly search by (reports have no
            # title/name of their own, they're identified by what was
            # scanned).
            query = query.where(Target.value.ilike(f"%{search}%"))
            count_query = count_query.where(Target.value.ilike(f"%{search}%"))
        if start_date is not None:
            # Filters on generated_at, consistent with the default sort
            # field -- same inclusive-date-as-timestamptz reasoning as
            # ScanRepository.list_paginated's start_date/end_date.
            query = query.where(Report.generated_at >= start_date)
            count_query = count_query.where(Report.generated_at >= start_date)
        if end_date is not None:
            query = query.where(Report.generated_at < end_date + timedelta(days=1))
            count_query = count_query.where(Report.generated_at < end_date + timedelta(days=1))

        order = Report.generated_at.desc() if sort_descending else Report.generated_at.asc()
        query = query.order_by(order).offset((page - 1) * page_size).limit(page_size)

        total = (await self.session.execute(count_query)).scalar_one()
        result = await self.session.execute(query)
        return [(row[0], row[1], row[2]) for row in result.all()], total

    async def count_total(self, *, owner_id: uuid.UUID | None = None) -> int:
        query = select(func.count()).select_from(Report)
        if owner_id is not None:
            query = query.join(Scan, Scan.id == Report.scan_id).where(Scan.created_by == owner_id)
        result = await self.session.execute(query)
        return result.scalar_one()

    async def count_since(self, *, since: datetime, owner_id: uuid.UUID | None = None) -> int:
        query = select(func.count()).select_from(Report).where(Report.generated_at >= since)
        if owner_id is not None:
            query = query.join(Scan, Scan.id == Report.scan_id).where(Scan.created_by == owner_id)
        result = await self.session.execute(query)
        return result.scalar_one()

    async def count_by_format(self, *, owner_id: uuid.UUID | None = None) -> dict[str, int]:
        query = select(Report.format, func.count()).group_by(Report.format)
        if owner_id is not None:
            query = query.join(Scan, Scan.id == Report.scan_id).where(Scan.created_by == owner_id)
        result = await self.session.execute(query)
        # Explicit zero-filled dict (not just whatever the query
        # returns) so a format with zero reports still appears --
        # ReportFormatCounts is a total schema, same "every key present"
        # reasoning as roles.py's ROLE_PERMISSIONS being total over Role.
        counts = {"pdf": 0, "json": 0}
        for fmt, count in result.all():
            if fmt in counts:
                counts[fmt] = count
        return counts

    async def top_finding_categories(
        self, *, owner_id: uuid.UUID | None = None, limit: int = 5
    ) -> list[tuple[str, int]]:
        """
        'Categories' for the Reports Center: the most common finding
        categories among scans that have at least one generated report.
        This is a different axis from DashboardRepository's
        severity_distribution (category, not severity; scoped to
        scans with a report, not every scan org-wide) -- not a
        duplicate of an existing aggregate.
        """
        reported_scan_ids = select(Report.scan_id).distinct().subquery()
        query = (
            select(Finding.category, func.count())
            .join(reported_scan_ids, Finding.scan_id == reported_scan_ids.c.scan_id)
            .group_by(Finding.category)
            .order_by(func.count().desc())
            .limit(limit)
        )
        if owner_id is not None:
            query = query.join(Scan, Scan.id == Finding.scan_id).where(Scan.created_by == owner_id)
        result = await self.session.execute(query)
        return list(result.all())
