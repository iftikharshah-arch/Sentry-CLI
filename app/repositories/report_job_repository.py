"""Persistence for restart-safe report generation jobs."""
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select, update

from app.models.report_job import ReportJob
from app.repositories.base import BaseRepository


class ReportJobRepository(BaseRepository[ReportJob]):
    model = ReportJob

    async def get_by_scan_and_format(self, scan_id: uuid.UUID, format: str) -> ReportJob | None:
        result = await self.session.execute(select(ReportJob).where(ReportJob.scan_id == scan_id, ReportJob.format == format))
        return result.scalar_one_or_none()

    async def queue(self, *, scan_id: uuid.UUID, format: str, generated_by: uuid.UUID) -> ReportJob:
        job = await self.get_by_scan_and_format(scan_id, format)
        if job is None:
            job = await self.add(ReportJob(scan_id=scan_id, format=format, generated_by=generated_by, status="queued"))
        else:
            job.status = "queued"
            job.generated_by = generated_by
            job.error_message = None
            job.updated_at = datetime.now(timezone.utc)
            await self.session.flush()
        await self.session.commit()
        return job

    async def set_status(self, job: ReportJob, status: str, *, error: str | None = None) -> None:
        job.status = status
        job.error_message = error
        job.updated_at = datetime.now(timezone.utc)
        if status == "running":
            job.attempts += 1
        if status in ("ready", "failed"):
            job.claimed_by = None
            job.lease_expires_at = None
        await self.session.commit()

    async def claim(self, job_id: uuid.UUID, worker_id: str, *, lease_minutes: int = 30) -> ReportJob | None:
        """Atomically lease a job so only one backend worker generates it."""
        now = datetime.now(timezone.utc)
        result = await self.session.execute(
            update(ReportJob)
            .where(
                ReportJob.id == job_id,
                ReportJob.attempts < 3,
                or_(
                    ReportJob.status == "queued",
                    (ReportJob.status == "running") & (ReportJob.lease_expires_at < now),
                ),
            )
            .values(
                status="running",
                claimed_by=worker_id,
                lease_expires_at=now + timedelta(minutes=lease_minutes),
                attempts=ReportJob.attempts + 1,
                updated_at=now,
                error_message=None,
            )
            .returning(ReportJob)
        )
        job = result.scalar_one_or_none()
        await self.session.commit()
        return job

    async def recoverable(self) -> list[ReportJob]:
        now = datetime.now(timezone.utc)
        result = await self.session.execute(
            select(ReportJob).where(
                or_(ReportJob.status == "queued", (ReportJob.status == "running") & (ReportJob.lease_expires_at < now))
            )
        )
        return list(result.scalars().all())
