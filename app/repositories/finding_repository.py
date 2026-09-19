"""Finding repository -- all `findings` table access goes through here."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from app.models.cve import FindingCVE
from app.models.finding import Finding
from app.repositories.base import BaseRepository


class FindingRepository(BaseRepository[Finding]):
    model = Finding

    async def list_for_scan_paginated(
        self,
        scan_id: uuid.UUID,
        *,
        page: int,
        page_size: int,
        severity_filter: str | None = None,
    ) -> tuple[list[Finding], int]:
        # Nested eager-load (cve_links -> cve) -- without it, serializing
        # each finding's CVEs in app/api/v1/scans.py list_scan_findings
        # would lazy-load per link. Correction: an earlier version of this
        # comment claimed GET /scans/{id} already handled this correctly --
        # it did not (ScanRepository.get_with_detail had the same gap,
        # fixed alongside this one, not before it).
        query = (
            select(Finding)
            .options(selectinload(Finding.cve_links).selectinload(FindingCVE.cve))
            .where(Finding.scan_id == scan_id)
        )
        count_query = select(func.count()).select_from(Finding).where(Finding.scan_id == scan_id)

        if severity_filter is not None:
            query = query.where(Finding.severity == severity_filter)
            count_query = count_query.where(Finding.severity == severity_filter)

        query = query.order_by(Finding.created_at.desc()).offset((page - 1) * page_size).limit(page_size)

        total = (await self.session.execute(count_query)).scalar_one()
        result = await self.session.execute(query)
        return list(result.scalars().all()), total

    async def get_by_id_with_cves(self, finding_id: uuid.UUID) -> Finding | None:
        """
        Single-finding fetch with `cve_links -> cve` eager-loaded --
        added for AI Intelligence's per-finding explanation endpoint
        (app/api/v1/ai_intelligence.py), which needs a finding's linked
        CVEs but only one finding at a time (unlike the two methods
        below, which are scan-scoped). BaseRepository.get_by_id doesn't
        eager-load anything, so a plain call would lazy-load
        `finding.cve_links` and raise MissingGreenlet under async
        SQLAlchemy -- same reasoning as the nested eager-loads already
        used above and in ScanRepository.get_with_detail.
        """
        query = (
            select(Finding)
            .options(selectinload(Finding.cve_links).selectinload(FindingCVE.cve))
            .where(Finding.id == finding_id)
        )
        result = await self.session.execute(query)
        return result.scalar_one_or_none()

    async def list_all_for_scan(self, scan_id: uuid.UUID) -> list[Finding]:
        """
        Unpaginated -- for internal callers (the Risk Engine) that need
        every finding for a scan at once to compute an aggregate score,
        not a page of them for an API response.
        """
        query = (
            select(Finding)
            .options(selectinload(Finding.cve_links).selectinload(FindingCVE.cve))
            .where(Finding.scan_id == scan_id)
        )
        result = await self.session.execute(query)
        return list(result.scalars().all())
