"""Optional, path-safe report retention cleanup."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from app.config.settings import get_settings
from app.core.logging import get_logger
from app.models.report import Report
from app.repositories.report_job_repository import ReportJobRepository

logger = get_logger("app.report_generation.retention")


async def enforce_report_retention(session_factory) -> int:
    settings = get_settings()
    if settings.REPORT_RETENTION_DAYS <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.REPORT_RETENTION_DAYS)
    storage_root = Path(settings.REPORTS_STORAGE_DIR).resolve()
    removed = 0
    async with session_factory() as session:
        reports = list((await session.execute(select(Report).where(Report.generated_at < cutoff))).scalars().all())
        jobs = ReportJobRepository(session)
        for report in reports:
            path = Path(report.file_path).resolve()
            # Never delete an old/legacy file outside the configured report
            # root. Retention must not become an arbitrary-file primitive.
            if not path.is_relative_to(storage_root):
                logger.warning("report_retention_path_outside_root", extra={"report_id": str(report.id)})
                continue
            path.unlink(missing_ok=True)
            job = await jobs.get_by_scan_and_format(report.scan_id, report.format)
            if job is not None:
                await jobs.set_status(job, "failed", error="expired_by_retention_policy")
            await session.delete(report)
            removed += 1
        await session.commit()
    return removed
