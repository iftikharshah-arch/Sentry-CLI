"""Scan repository -- all `scans` table access goes through here."""

import uuid
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import column, func, or_, select, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import selectinload

from app.models.cve import FindingCVE
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.scan_module import ScanModule
from app.models.target import Target
from app.repositories.base import BaseRepository


class ScanRepository(BaseRepository[Scan]):
    model = Scan

    async def get_with_detail(self, scan_id: uuid.UUID) -> Scan | None:
        result = await self.session.execute(
            select(Scan)
            .options(
                selectinload(Scan.target),
                selectinload(Scan.modules),
                # Nested eager-load: findings -> cve_links -> the CVE each
                # link points to. Without the two .selectinload() calls
                # nested here, iterating finding.cve_links[i].cve in the
                # route (app/api/v1/scans.py get_scan) would lazy-load per
                # link -- under async SQLAlchemy that typically raises
                # MissingGreenlet rather than silently working, so this
                # isn't just a performance gap, it's a correctness one.
                selectinload(Scan.findings)
                .selectinload(Finding.cve_links)
                .selectinload(FindingCVE.cve),
            )
            .where(Scan.id == scan_id)
        )
        return result.scalar_one_or_none()

    async def list_scheduled(self) -> list[Scan]:
        """
        Graceful Scan Shutdown / startup pairing (Claude 1 / Scan Engine
        & Orchestration): every scan still in status SCHEDULED, used at
        application startup to re-arm the in-process asyncio.sleep task
        for each (see app/api/v1/scans.py's reschedule_pending_scans).
        A SCHEDULED scan has done no orchestration work yet, so simply
        re-arming it on restart is lossless -- unlike RUNNING/PENDING/
        PAUSED scans, which had actual in-flight state that a process
        restart genuinely interrupts (see mark_active_as_interrupted).
        """
        result = await self.session.execute(select(Scan).where(Scan.status == "SCHEDULED"))
        return list(result.scalars().all())

    async def mark_active_as_interrupted(self) -> int:
        """
        Graceful Scan Shutdown: bulk-marks every scan that had actually
        started orchestrating (RUNNING, PAUSED) or was waiting for a
        queue slot (PENDING) as FAILED, so a restart doesn't leave scans
        silently stuck showing "in progress" forever with no process
        left to ever move them along. Returns the number of rows
        affected, purely for logging.

        SCHEDULED is deliberately excluded -- those scans haven't
        started yet and are re-armed on the next startup instead (see
        list_scheduled), so marking them FAILED here would be wrong.
        """
        result = await self.session.execute(
            update(Scan)
            .where(Scan.status.in_(("PENDING", "RUNNING", "PAUSED")))
            .values(status="FAILED", completed_at=datetime.now(timezone.utc))
        )
        await self.session.commit()
        return result.rowcount or 0

    async def list_paginated(
        self,
        *,
        page: int,
        page_size: int,
        status_filter: str | None = None,
        target_id: uuid.UUID | None = None,
        sort_descending: bool = True,
        created_by: uuid.UUID | None = None,
        start_date: date | None = None,
        end_date: date | None = None,
        technology: str | None = None,
        search: str | None = None,
    ) -> tuple[list[Scan], int]:
        # History responses include the human-readable target. Eager-load it
        # here so route serialization never triggers async lazy loading.
        query = select(Scan).options(selectinload(Scan.target))
        count_query = select(func.count()).select_from(Scan)

        if search and search.strip():
            pattern = f"%{search.strip()}%"
            query = query.join(Target, Target.id == Scan.target_id).where(
                or_(Scan.name.ilike(pattern), Target.value.ilike(pattern))
            )
            count_query = count_query.join(Target, Target.id == Scan.target_id).where(
                or_(Scan.name.ilike(pattern), Target.value.ilike(pattern))
            )

        if status_filter is not None:
            query = query.where(Scan.status == status_filter)
            count_query = count_query.where(Scan.status == status_filter)
        if target_id is not None:
            query = query.where(Scan.target_id == target_id)
            count_query = count_query.where(Scan.target_id == target_id)
        if created_by is not None:
            # IAM_AND_RBAC.md section 2a: a caller without view_all_scans
            # is restricted server-side to scans they created, rather than
            # seeing everything and being 403'd per item -- see
            # app/api/v1/scans.py's list_scans for the permission check
            # that decides whether this filter is applied at all.
            query = query.where(Scan.created_by == created_by)
            count_query = count_query.where(Scan.created_by == created_by)
        if start_date is not None:
            # Filters on created_at, consistent with the default sort
            # field. Compared as a date against a timestamptz column --
            # Postgres implicitly casts to midnight UTC, an inclusive
            # start-of-day boundary. (Claude 1's reasoning, unchanged.)
            query = query.where(Scan.created_at >= start_date)
            count_query = count_query.where(Scan.created_at >= start_date)
        if end_date is not None:
            # Inclusive of the whole end_date -- compare against the
            # START of the next day rather than "<=" end_date's own
            # midnight, which would silently exclude every scan created
            # after 00:00:00 on end_date itself.
            query = query.where(Scan.created_at < end_date + timedelta(days=1))
            count_query = count_query.where(Scan.created_at < end_date + timedelta(days=1))
        if technology is not None:
            # No direct column -- detected technologies live in
            # scan_modules.raw_data["technologies"] (JSONB array),
            # written by technology_scanner. Matches if ANY element's
            # "name" contains the requested value (case-insensitive).
            # Postgres-only; fine since this filter is only exercised
            # through the real API against a real Postgres session.
            tech_element = func.jsonb_array_elements(
                ScanModule.raw_data["technologies"]
            ).table_valued(column("value", JSONB), joins_implicitly=True)
            technology_exists = (
                select(1)
                .select_from(ScanModule)
                .where(
                    ScanModule.scan_id == Scan.id,
                    ScanModule.module_name == "technology_scanner",
                    tech_element.c.value["name"].astext.ilike(f"%{technology}%"),
                )
                .exists()
            )
            query = query.where(technology_exists)
            count_query = count_query.where(technology_exists)

        order = Scan.created_at.desc() if sort_descending else Scan.created_at.asc()
        query = query.order_by(order).offset((page - 1) * page_size).limit(page_size)

        total = (await self.session.execute(count_query)).scalar_one()
        result = await self.session.execute(query)
        return list(result.scalars().all()), total
