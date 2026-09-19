"""Durable, restart-recoverable report job execution."""
import asyncio
import uuid
import os

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.core.metrics import REPORT_JOB_OUTCOMES
from app.repositories.report_job_repository import ReportJobRepository
from app.services.report_generation.service import ReportGenerationService

logger = get_logger("app.report_generation.jobs")
_tasks: set[asyncio.Task] = set()
MAX_ATTEMPTS = 3


async def run_job_in_session(session: AsyncSession, job, *, already_claimed: bool = False) -> None:
    repo = ReportJobRepository(session)
    if not already_claimed:
        worker_id = f"{os.getpid()}-{uuid.uuid4().hex[:12]}"
        job = await repo.claim(job.id, worker_id)
        if job is None:
            return
    REPORT_JOB_OUTCOMES.labels(format=job.format, status="running").inc()
    try:
        await ReportGenerationService(session).generate(job.scan_id, job.format, generated_by=job.generated_by)
    except Exception as exc:
        safe_error = type(exc).__name__
        await repo.set_status(job, "failed", error=safe_error)
        REPORT_JOB_OUTCOMES.labels(format=job.format, status="failed").inc()
        logger.exception("report_job_failed", extra={"job_id": str(job.id), "scan_id": str(job.scan_id), "format": job.format})
        raise
    await repo.set_status(job, "ready")
    REPORT_JOB_OUTCOMES.labels(format=job.format, status="ready").inc()


async def _run_job(job_id: uuid.UUID, session_factory) -> None:
    async with session_factory() as session:
        repo = ReportJobRepository(session)
        worker_id = f"{os.getpid()}-{uuid.uuid4().hex[:12]}"
        job = await repo.claim(job_id, worker_id)
        if job is None:
            return
        try:
            await run_job_in_session(session, job, already_claimed=True)
        except Exception:
            return


def schedule_job(job_id: uuid.UUID, session_factory) -> asyncio.Task:
    task = asyncio.create_task(_run_job(job_id, session_factory))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return task


def resume_report_jobs(session_factory) -> asyncio.Task:
    async def _resume() -> None:
        async with session_factory() as session:
            jobs = await ReportJobRepository(session).recoverable()
            for job in jobs:
                if job.attempts < MAX_ATTEMPTS:
                    schedule_job(job.id, session_factory)
                else:
                    await ReportJobRepository(session).set_status(job, "failed", error="maximum_attempts_exceeded")

    task = asyncio.create_task(_resume())
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return task


async def stop_report_jobs() -> None:
    tasks = list(_tasks)
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
