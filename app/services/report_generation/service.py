"""
Report Generation Service -- REPORT_SPECIFICATION.md, ties together
data_assembler + json_renderer/pdf_renderer + persistence.

File paths are generated server-side only, as {scan_id}/{format}.{ext}
(ThreatModel.md's path-traversal control) -- never derived from any
client-supplied input.

Settings.REPORTS_STORAGE_DIR defaults to /tmp/vulnscanner_reports for
local dev, which is NOT durable storage in most deployment
environments (containers/ephemeral filesystems can wipe /tmp on
restart) -- flagged here as something that needs a real persistent
volume or object storage path configured in any actual deployment,
not something to trust as-is.
"""

import json
import os
import uuid
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from app.config.settings import get_settings
from app.core.exceptions import ConflictError, NotFoundError
from app.core.logging import get_logger
from app.repositories.report_repository import ReportRepository
from app.repositories.user_repository import UserRepository
from app.services.notifications.event_types import NotificationEventType
from app.services.notifications.notification_service import NotificationService
from app.services.report_generation.data_assembler import assemble
from app.services.report_generation.json_renderer import render_json

logger = get_logger("app.report_generation.service")

_TERMINAL_STATUSES = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}


class ReportGenerationService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.report_repo = ReportRepository(session)

    async def generate(self, scan_id: uuid.UUID, format: str, *, generated_by: uuid.UUID) -> None:
        """
        REPORT_SPECIFICATION.md section 3: report generation requires
        the scan to be in a terminal state -- generating against a
        RUNNING scan would produce a report for data that's still
        changing under it.
        """
        data = await assemble(self.session, scan_id)
        if data is None:
            raise NotFoundError(f"Scan {scan_id} was not found.")

        if data.scan.status not in _TERMINAL_STATUSES:
            raise ConflictError(
                f"Scan {scan_id} is not in a terminal state (status={data.scan.status}); "
                "reports can only be generated for completed, failed, or cancelled scans."
            )

        user = await UserRepository(self.session).get_by_id(generated_by)
        data.initiating_username = user.username if user else "unknown"

        settings = get_settings()
        scan_dir = Path(settings.REPORTS_STORAGE_DIR) / str(scan_id)
        scan_dir.mkdir(parents=True, exist_ok=True)

        if format == "json":
            # file_path = "json.json" -- looks odd, but this is
            # ThreatModel.md's exact pattern: "{scan_id}/{format}.{ext}".
            # scan_id is already the directory; format=json, ext=json.
            payload = render_json(data)
            file_path = scan_dir / "json.json"
            file_path.write_text(json.dumps(payload, indent=2, default=str))
        elif format == "pdf":
            # Lazy import -- see pdf_renderer.py's own docstring for why
            # (WeasyPrint may not be installed/available; a JSON-only
            # deployment shouldn't fail to even import this service).
            from app.services.report_generation.pdf_renderer import render_pdf_bytes

            pdf_bytes = render_pdf_bytes(data)
            file_path = scan_dir / "pdf.pdf"
            file_path.write_bytes(pdf_bytes)
        else:
            raise ValueError(f"Unsupported report format: {format}")  # API layer validates before this is reachable

        await self.report_repo.upsert(
            scan_id=scan_id, format=format, file_path=str(file_path), generated_by=generated_by
        )

        # In-app notification, one per successful generate() call --
        # deliberately NOT deduped across formats. The orchestrator's
        # eager path (_trigger_eager_report_generation) calls this twice
        # per scan (json then pdf), so a scan reaching COMPLETED
        # produces two REPORT_GENERATED notifications today. Chose not
        # to suppress the second one: a caller who only ever generates
        # PDF on demand (never JSON) still needs to be notified, and
        # there's no cheap way from inside this single-format call to
        # know whether a sibling-format notification already fired this
        # session without a second query. Flagging this as a real,
        # visible tradeoff rather than a silent decision -- worth
        # revisiting (e.g. a short per-scan dedup window) if the double
        # notification on eager-generated scans turns out to be
        # annoying in practice. notify() only flushes, so this rides on
        # the commit immediately after.
        await NotificationService(self.session).notify(
            user_id=generated_by,
            event_type=NotificationEventType.REPORT_GENERATED,
            title=f"Report ready ({format.upper()})",
            link=f"/scans/{scan_id}/report",
            metadata={"scan_id": str(scan_id), "format": format},
        )

        await self.session.commit()

        logger.info("report_generated", extra={"scan_id": str(scan_id), "format": format, "file_path": str(file_path)})

    async def get_report_path(self, scan_id: uuid.UUID, format: str) -> str | None:
        report = await self.report_repo.get_by_scan_and_format(scan_id, format)
        if report is None:
            return None
        if not os.path.exists(report.file_path):
            # File-path row exists in the DB but the file itself is
            # gone (e.g. /tmp was wiped) -- treat as "not generated,"
            # not as a 500, so the client's natural retry (call
            # generate again) is the correct recovery path.
            logger.warning("report_file_missing_on_disk", extra={"scan_id": str(scan_id), "path": report.file_path})
            return None
        return report.file_path
