"""
Report routes -- API_CONTRACTS.md section 6.

POST .../generate returns 202 immediately with status "generating" and
runs actual generation as a background task -- the contract's response
envelope implies async (status: "generating" is a transient value, not
a terminal one), matching the same pattern already used for scan
orchestration (app/api/v1/scans.py), including the same background-task
reference-holding fix (a bare asyncio.create_task() with no held
reference is eligible for garbage collection mid-execution -- a real
bug Claude A's review caught elsewhere in this codebase; not repeating
it here).
"""

import asyncio
import uuid
from datetime import date, datetime, timezone

from fastapi import APIRouter, Depends, Query
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError, ValidationAppException
from app.core.logging import get_logger
from app.db.session import get_db_session, get_session_factory
from app.models.user import User
from app.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, PaginatedResponse
from app.schemas.report import (
    ReportCategoryCount,
    ReportFormatCounts,
    ReportGenerateResponse,
    ReportJobStatusResponse,
    ReportListItem,
    ReportStatsResponse,
)
from app.repositories.report_repository import ReportRepository
from app.repositories.report_job_repository import ReportJobRepository
from app.repositories.scan_repository import ScanRepository
from app.security.dependencies import get_current_user
from app.security.roles import Permission, role_has_permission
from app.services.report_generation.service import ReportGenerationService
from app.services.report_generation.jobs import run_job_in_session, schedule_job

logger = get_logger("app.api.reports")
router = APIRouter(prefix="/reports", tags=["reports"])

_VALID_FORMATS = {"pdf", "json"}
_background_report_tasks: set[asyncio.Task] = set()  # see module docstring


def _ensure_can_access_report(scan, user: User) -> None:
    """
    IAM_AND_RBAC.md section 2a / REPORT_SPECIFICATION.md section 5: a
    report is derived data over a scan, so it inherits the scan's
    visibility rule -- owner, or a role holding `download_all_reports`,
    may generate or download it. 404 (not 403), same reasoning as
    scans.py's _ensure_can_view_scan: a restricted caller shouldn't be
    able to tell "this scan doesn't exist" apart from "it exists but
    isn't yours" by probing scan_id values against this endpoint.
    """
    if scan.created_by != user.id and not role_has_permission(user.role, Permission.DOWNLOAD_ALL_REPORTS):
        raise NotFoundError(f"Scan {scan.id} was not found.")


async def _run_background_generation(scan_id: uuid.UUID, format: str, generated_by: uuid.UUID, session_factory) -> None:
    async with session_factory() as session:
        try:
            await ReportGenerationService(session).generate(scan_id, format, generated_by=generated_by)
        except Exception:
            logger.exception("report_generation_failed", extra={"scan_id": str(scan_id), "format": format})


@router.post(
    "/{scan_id}/generate",
    response_model=ReportGenerateResponse,
    status_code=202,
    summary="Generate a report (async)",
    responses={
        404: {"description": "Scan not found, or the caller lacks download_all_reports and does not own it."},
        409: {"description": "Scan is not yet in a terminal state."},
        422: {"description": "Invalid format."},
    },
)
async def generate_report(
    scan_id: uuid.UUID,
    format: str = Query(..., pattern="^(pdf|json)$"),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
    session_factory=Depends(get_session_factory),
) -> ReportGenerateResponse:
    if format not in _VALID_FORMATS:
        raise ValidationAppException(
            f"Unsupported format '{format}'.",
            details=[{"field": "format", "issue": f"'{format}' is not supported; must be 'pdf' or 'json'"}],
        )

    # Fail fast on obvious problems (scan missing/not terminal) inside
    # THIS request rather than only discovering them inside the
    # background task -- the ConflictError/NotFoundError from a quick
    # synchronous check here produce a proper 404/409 response;
    # failures inside the background task can only be logged, not
    # returned to the caller (same limitation scan orchestration has).
    scan = await ScanRepository(session).get_by_id(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_access_report(scan, user)

    _TERMINAL_STATUSES = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
    if scan.status not in _TERMINAL_STATUSES:
        raise ConflictError(f"Scan {scan_id} is not in a terminal state (status={scan.status}).")

    job = await ReportJobRepository(session).queue(
        scan_id=scan_id, format=format, generated_by=user.id
    )

    if format == "pdf":
        # PDF downloads are user-initiated and the frontend immediately
        # requests the resulting file. Running this in an opaque background
        # task hid renderer failures: POST returned 202, then GET polled 404
        # until timeout with no useful error. The portable renderer is fast,
        # so complete it here and return only when the file is actually ready.
        await run_job_in_session(session, job)
        return ReportGenerateResponse(scan_id=scan_id, format=format, status="ready", job_id=job.id)

    schedule_job(job.id, session_factory)

    # Compatibility label retained for existing clients; /jobs/{scan_id}
    # exposes the precise durable queued/running state.
    return ReportGenerateResponse(scan_id=scan_id, format=format, status="generating", job_id=job.id)


@router.get("/jobs/{scan_id}", response_model=ReportJobStatusResponse, summary="Get durable report job status")
async def get_report_job_status(
    scan_id: uuid.UUID,
    format: str = Query(..., pattern="^(pdf|json)$"),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> ReportJobStatusResponse:
    scan = await ScanRepository(session).get_by_id(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_access_report(scan, user)
    job = await ReportJobRepository(session).get_by_scan_and_format(scan_id, format)
    if job is None:
        raise NotFoundError(f"No {format} report job exists for scan {scan_id}.")
    return ReportJobStatusResponse(
        job_id=job.id, scan_id=job.scan_id, format=job.format, status=job.status,
        attempts=job.attempts, error_message=job.error_message,
    )


@router.get(
    "/{scan_id}",
    summary="Download a generated report",
    responses={
        404: {
            "description": (
                "Report not yet generated for this format, scan not found, "
                "or the caller lacks download_all_reports and does not own the scan."
            )
        }
    },
)
async def get_report(
    scan_id: uuid.UUID,
    format: str = Query(..., pattern="^(pdf|json)$"),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
):
    scan = await ScanRepository(session).get_by_id(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_access_report(scan, user)

    service = ReportGenerationService(session)
    file_path = await service.get_report_path(scan_id, format)
    if file_path is None:
        raise NotFoundError(f"No {format} report has been generated for scan {scan_id} yet. Call generate first.")

    if format == "pdf":
        return FileResponse(
            file_path, media_type="application/pdf",
            filename=f"scan-{scan_id}-report.pdf",
            headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}-report.pdf"'},
        )

    import json as json_module

    with open(file_path) as f:
        content = json_module.load(f)
    return JSONResponse(content=content)


# --- Reports Center (dashboard/list tier) ------------------------------
#
# FINAL_POLISH_REVIEW.md item 7: everything above this point only ever
# fetches a report per-scan (POST .../generate, GET /{scan_id}) -- there
# was no aggregate view over reports at all, which is exactly why
# ReportsPage.tsx has been a dead end ("there is no GET /reports list
# endpoint"). The two routes below are genuinely new surface area, not
# an extension of an existing one; kept in this same file (rather than a
# new reports_dashboard.py) so nothing needs registering in main.py --
# this router is already mounted.
#
# Both share the same ownership-vs-blanket-visibility rule as
# _ensure_can_access_report/list_scans (IAM_AND_RBAC.md section 2a): a
# caller without download_all_reports is filtered server-side to
# reports on scans they created, rather than seeing every report and
# being 403'd per row.


def _reports_owner_filter(user: User) -> uuid.UUID | None:
    owner_filter = None if role_has_permission(user.role, Permission.DOWNLOAD_ALL_REPORTS) else user.id
    if owner_filter is not None and not role_has_permission(user.role, Permission.DOWNLOAD_OWN_REPORTS):
        raise AuthorizationError("Role does not permit viewing reports.")
    return owner_filter


@router.get(
    "",
    response_model=PaginatedResponse[ReportListItem],
    summary="List generated reports (Reports Center)",
    description=(
        "Aggregate, filterable view across every generated report. "
        "Filterable by format/search/date range, sortable by generated_at."
    ),
    responses={422: {"description": "Unsupported sort field or format."}},
)
async def list_reports(
    format: str | None = Query(default=None, pattern="^(pdf|json)$"),
    search: str | None = Query(
        default=None, description="Case-insensitive substring match against the scan's target value."
    ),
    start_date: date | None = Query(default=None, description="Inclusive; filters on generated_at."),
    end_date: date | None = Query(default=None, description="Inclusive; filters on generated_at."),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    sort: str = Query(default="-generated_at"),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedResponse[ReportListItem]:
    descending = sort.startswith("-")
    sort_field = sort.lstrip("-")
    if sort_field != "generated_at":
        raise ValidationAppException(
            f"Unsupported sort field '{sort_field}'.",
            details=[
                {"field": "sort", "issue": f"'{sort_field}' is not a supported sort field; only 'generated_at' is supported"}
            ],
        )

    owner_filter = _reports_owner_filter(user)

    rows, total = await ReportRepository(session).list_paginated(
        page=page,
        page_size=page_size,
        format_filter=format,
        search=search,
        start_date=start_date,
        end_date=end_date,
        owner_id=owner_filter,
        sort_descending=descending,
    )
    items = [
        ReportListItem(
            id=report.id,
            scan_id=report.scan_id,
            format=report.format,
            generated_at=report.generated_at,
            generated_by=report.generated_by,
            target_value=target.value,
            target_type=target.target_type,
            scan_status=scan.status,
        )
        for report, scan, target in rows
    ]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


@router.get(
    "/stats/summary",
    response_model=ReportStatsResponse,
    summary="Reports Center statistics",
    description=(
        "Aggregate counts backing the Reports Center's Statistics/Categories "
        "panels: total reports, counts by format, reports generated this "
        "calendar month, and the most common finding categories among "
        "scans that have a generated report."
    ),
)
async def report_stats(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> ReportStatsResponse:
    owner_filter = _reports_owner_filter(user)

    repo = ReportRepository(session)
    now = datetime.now(timezone.utc)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)

    total = await repo.count_total(owner_id=owner_filter)
    by_format = await repo.count_by_format(owner_id=owner_filter)
    this_month = await repo.count_since(since=month_start, owner_id=owner_filter)
    categories = await repo.top_finding_categories(owner_id=owner_filter, limit=5)

    return ReportStatsResponse(
        total_reports=total,
        reports_by_format=ReportFormatCounts(**by_format),
        reports_this_month=this_month,
        top_categories=[ReportCategoryCount(category=c, count=n) for c, n in categories],
    )
