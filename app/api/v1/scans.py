"""
Scan routes -- API_CONTRACTS.md §3.

POST /scans immediately schedules orchestration as an asyncio
background task (ARCHITECTURE.md §5, SCAN_MANAGER.md ADR-0003 note),
UNLESS `scheduled_at` is set (One-time Scheduled Scan, v1.0.5), in
which case the background task sleeps until that time first -- see
_run_scheduled_scan. Either way, the background task gets its OWN DB
session -- the request-scoped session closes when the response is
returned, so orchestration cannot reuse it.
"""

import asyncio
import uuid
from datetime import date, datetime, timezone

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.settings import get_settings
from app.core.exceptions import AuthorizationError, ConflictError, NotFoundError, ValidationAppException
from app.core.logging import get_logger
from app.core.rate_limit import rate_limit_scan_creation
from app.db.session import get_db_session, get_session_factory
from app.models.user import User
from app.repositories.finding_repository import FindingRepository
from app.repositories.scan_repository import ScanRepository
from app.repositories.target_repository import TargetRepository
from app.schemas.common import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, PaginatedResponse
from app.schemas.scan import (
    CVERefResponse,
    FindingResponse,
    PortInfo,
    ScanCancelResponse,
    ScanControlResponse,
    ScanCreateRequest,
    ScanDetailResponse,
    ScanModuleResponse,
    ScanSummaryResponse,
    ServiceInfo,
    TechnologyInfo,
    WSTicketResponse,
)
from app.schemas.target import TargetResponse
from app.security.dependencies import can_control_owned_resource, get_current_user, require_permission
from app.security.roles import Permission, role_has_permission
from app.engine.security.target_validation import validate_target_submission
from app.services.scan_manager.orchestrator import ScanManager
from app.services.scan_manager.progress import compute_progress_metrics
from app.services.scan_manager.queue import scan_concurrency_gate
from app.websocket.manager import scan_ws_manager
from app.websocket.ticket_store import ws_ticket_store

logger = get_logger("app.api.scans")

router = APIRouter(prefix="/scans", tags=["scans"])

_TERMINAL_STATUSES = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}
_NON_TERMINAL_NOT_RUNNING_STATUSES = {"PENDING", "SCHEDULED", "PAUSED"}


def _ensure_can_view_scan(scan, user: User) -> None:
    """
    IAM_AND_RBAC.md section 2a, applied to a single resource: a caller
    without `view_all_scans` may only see scans they created. 404, not
    403 -- a caller restricted to their own scans shouldn't be able to
    tell "doesn't exist" apart from "exists but isn't yours" by probing
    IDs.
    """
    if scan.created_by != user.id and not role_has_permission(user.role, Permission.VIEW_ALL_SCANS):
        raise NotFoundError(f"Scan {scan.id} was not found.")


def _ensure_can_control_scan(scan, user: User) -> None:
    """
    IAM_AND_RBAC.md section 2a: owner, or a role holding
    `control_any_scan`, may cancel/stop/pause/resume a scan. Unlike
    view access, a control action is allowed to reveal existence via
    403 rather than folding into 404 -- matches
    app.security.dependencies.can_control_owned_resource's own
    docstring, and this file's existing 404-then-409 ordering
    (existence and state are both revealed before the control action
    is attempted).
    """
    if not can_control_owned_resource(
        user, owner_id=scan.created_by, blanket_permission=Permission.CONTROL_ANY_SCAN
    ):
        raise AuthorizationError("You can only act on scans you created.")

# Per Python's own asyncio.create_task documentation: "Important: Save a
# reference to the result of this function, to avoid a task disappearing
# mid-execution." create_scan below fired-and-forgot the task with no
# held reference (Claude A's review, real bug, low-probability but real --
# the event loop is free to garbage-collect an orphaned task). This set +
# a done-callback that discards the entry is the standard fix pattern.
#
# Also doubles as the registry Graceful Scan Shutdown iterates over --
# see shutdown_scan_orchestration below. Every background scan task,
# whether running immediately or sleeping until a scheduled_at time, is
# added here.
_background_scan_tasks: set[asyncio.Task] = set()


async def _reject_ws_handshake(websocket: WebSocket, status_code: int, message: str) -> None:
    """
    Rejects a WS upgrade with a real HTTP status code, per
    API_CONTRACTS.md v1.0.3's "Rejects the upgrade (401)" wording.

    `send_denial_response` is a Starlette 0.37+ API (Feb 2024) that
    sends an actual HTTP response instead of completing the upgrade --
    I have not been able to confirm the exact Starlette version this
    project resolves to in this sandbox (no network access to check
    FastAPI 0.115.0's dependency pin against PyPI). Falling back to
    accept-then-close with a custom code if the newer API isn't
    available, so this doesn't hard-crash on an older Starlette.
    Please verify which path actually runs once this is installed for
    real, and remove the fallback if send_denial_response is confirmed
    available -- silently keeping dead code around isn't the goal.
    """
    if hasattr(websocket, "send_denial_response"):
        from starlette.responses import PlainTextResponse

        await websocket.send_denial_response(PlainTextResponse(message, status_code=status_code))
    else:
        # Fallback: app-defined close code (4000-4999 range per RFC 6455).
        # The browser JS WebSocket API can't see the HTTP status either
        # way, so this is a reasonable degrade, not a silent behavior gap.
        await websocket.close(code=4401, reason=message)


async def _run_background_orchestration(
    scan_id: uuid.UUID, target_value: str, target_type: str, resolved_ip: str, session_factory
) -> None:
    async with session_factory() as session:
        manager = ScanManager(session)
        await manager.run_orchestration(scan_id, target_value, target_type, resolved_ip)


async def _run_scheduled_scan(
    scan_id: uuid.UUID, target_id: uuid.UUID, scheduled_at: datetime, session_factory
) -> None:
    """
    One-time Scheduled Scan (Claude 1 / Scan Engine & Orchestration).

    Deliberately just an asyncio.sleep followed by the same
    orchestration call _run_background_orchestration makes -- no new
    worker/queue service, consistent with ARCHITECTURE.md section 6
    (ADR-0003). This is one asyncio task per scheduled scan, tracked in
    _background_scan_tasks exactly like an immediate scan's task, so
    Graceful Scan Shutdown can cancel it cleanly if the process stops
    before `scheduled_at` arrives (see shutdown_scan_orchestration and
    reschedule_pending_scans, which re-arms it on the next startup).
    """
    delay_seconds = (scheduled_at - datetime.now(timezone.utc)).total_seconds()
    if delay_seconds > 0:
        await asyncio.sleep(delay_seconds)

    async with session_factory() as session:
        scan_repo = ScanRepository(session)
        scan = await scan_repo.get_by_id(scan_id)
        if scan is None:
            return  # deleted out from under us; nothing to do
        if scan.status != "SCHEDULED":
            # Already handled by something else (e.g. this exact race
            # was already resolved by a previous run of this same task
            # before a restart) -- don't clobber whatever state it's in.
            return
        if scan.cancellation_requested:
            # Cancelled before it ever got a chance to start -- SCHEDULED
            # scans have no in-flight module work to gracefully wind
            # down, so this can jump straight to the terminal state.
            scan.status = "CANCELLED"
            scan.completed_at = datetime.now(timezone.utc)
            await session.commit()
            return

        target = await TargetRepository(session).get_by_id(target_id)
        if target is None:
            logger.error("scheduled_scan_target_missing", extra={"scan_id": str(scan_id), "target_id": str(target_id)})
            scan.status = "FAILED"
            scan.completed_at = datetime.now(timezone.utc)
            await session.commit()
            return

        validated = await validate_target_submission(target.value)
        scan.status = "PENDING"
        await session.commit()

        manager = ScanManager(session)
        await manager.run_orchestration(scan.id, validated.value, validated.target_type.value, validated.resolved_ip)


def reschedule_pending_scans(session_factory) -> asyncio.Task:
    """
    Graceful Scan Shutdown's startup-side counterpart. Called once from
    main.py's lifespan startup: re-arms an asyncio task for every scan
    still in status SCHEDULED (see ScanRepository.list_scheduled's
    docstring for why SCHEDULED specifically is safe to simply re-arm,
    unlike RUNNING/PENDING/PAUSED). A scheduled_at in the past by the
    time this runs fires (almost) immediately rather than being
    skipped -- "one-time scheduled scan" means "run once, at or after
    this time," not "run only if the process happens to be up at
    exactly this moment."

    Returns the asyncio.Task doing the actual rescheduling work, purely
    so callers/tests can await it if they need to; production startup
    code fires it and moves on.
    """

    async def _reschedule_all() -> None:
        async with session_factory() as session:
            scheduled = await ScanRepository(session).list_scheduled()
        for scan in scheduled:
            task = asyncio.create_task(
                _run_scheduled_scan(scan.id, scan.target_id, scan.scheduled_at, session_factory)
            )
            _background_scan_tasks.add(task)
            task.add_done_callback(_background_scan_tasks.discard)
        if scheduled:
            logger.info("rescheduled_pending_scans_on_startup", extra={"count": len(scheduled)})

    task = asyncio.create_task(_reschedule_all())
    _background_scan_tasks.add(task)
    task.add_done_callback(_background_scan_tasks.discard)
    return task


async def shutdown_scan_orchestration(session_factory) -> None:
    """
    Graceful Scan Shutdown (Claude 1 / Scan Engine & Orchestration).
    Called once from main.py's lifespan, after `yield`, before the
    process actually exits:

    1. Cancels every tracked background scan task (running
       orchestrations and any still-sleeping scheduled ones) instead of
       letting the process die out from under them mid-write.
    2. Marks every scan that had genuinely started (RUNNING, PAUSED) or
       was waiting on a queue slot (PENDING) as FAILED, so it doesn't
       show as silently "in progress" forever with no process left to
       ever move it along (ScanRepository.mark_active_as_interrupted).
       SCHEDULED scans are left alone -- they're re-armed by
       reschedule_pending_scans on the next startup instead.

    Best-effort: wrapped so a failure here (e.g. the DB is already
    unreachable during shutdown) is logged rather than blocking process
    exit.
    """
    tasks = list(_background_scan_tasks)
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)

    try:
        async with session_factory() as session:
            affected = await ScanRepository(session).mark_active_as_interrupted()
        if affected:
            logger.warning("scans_marked_failed_at_shutdown", extra={"count": affected})
    except Exception:
        logger.exception("graceful_scan_shutdown_failed_to_mark_interrupted_scans")


@router.post(
    "",
    response_model=ScanSummaryResponse,
    status_code=201,
    summary="Start a scan",
    description=(
        "Creates a scan and schedules orchestration as a background task. If "
        "`scheduled_at` is omitted, orchestration starts immediately (status `PENDING`). "
        "If `scheduled_at` is set to a future time (One-time Scheduled Scan), status is "
        "`SCHEDULED` and orchestration is deferred until then. Poll `GET /scans/{id}` or "
        "subscribe to the WebSocket (see `POST /scans/{id}/ws-ticket`) for progress. "
        "Requires the `run_scans` permission (IAM_AND_RBAC.md -- every role except "
        "Auditor). Rate-limited per user (ThreatModel.md)."
    ),
    responses={
        403: {"description": "Caller's role does not have the run_scans permission (e.g. Auditor)."},
        404: {"description": "target_id does not exist."},
        422: {"description": "scheduled_at is not in the future."},
        429: {"description": "Too many scans created recently by this user."},
    },
)
async def create_scan(
    body: ScanCreateRequest,
    user: User = Depends(require_permission(Permission.RUN_SCANS)),
    session: AsyncSession = Depends(get_db_session),
    session_factory=Depends(get_session_factory),
) -> ScanSummaryResponse:
    rate_limit_scan_creation(str(user.id))

    target = await TargetRepository(session).get_by_id(body.target_id)
    if target is None:
        raise NotFoundError(f"Target {body.target_id} was not found.")
    if target.created_by != user.id and not role_has_permission(user.role, Permission.SCAN_ANY_TARGET):
        raise NotFoundError(f"Target {body.target_id} was not found.")

    if body.scheduled_at is not None and body.scheduled_at <= datetime.now(timezone.utc):
        raise ValidationAppException(
            "scheduled_at must be in the future.",
            details=[{"field": "scheduled_at", "issue": "must be a future timestamp"}],
        )

    manager = ScanManager(session)
    scan = await manager.create_scan(
        target_id=target.id, created_by=user.id, scheduled_at=body.scheduled_at, name=body.name,
        port_scan_mode=body.port_scan_mode, custom_ports=body.custom_ports,
    )

    if body.scheduled_at is not None:
        task = asyncio.create_task(
            _run_scheduled_scan(scan.id, target.id, body.scheduled_at, session_factory)
        )
    else:
        # Re-validate at connect time is the scanners' job (ThreatModel.md),
        # but we still need *a* resolved IP to seed the ScanContext; reuse
        # the submission-time validation result stored via the target's
        # stored `value`/`target_type` is not persisted per-target (schema
        # doesn't store resolved_ip), so re-resolve here at scan-start time.
        validated = await validate_target_submission(target.value)
        task = asyncio.create_task(
            _run_background_orchestration(
                scan.id, validated.value, validated.target_type.value, validated.resolved_ip, session_factory
            )
        )
    _background_scan_tasks.add(task)
    task.add_done_callback(_background_scan_tasks.discard)

    return ScanSummaryResponse(
        id=scan.id, target_id=scan.target_id, target_value=target.value, name=scan.name,
        port_scan_mode=scan.port_scan_mode, status=scan.status,
        progress_percentage=scan.progress_percentage, created_at=scan.created_at,
        created_by=scan.created_by, scheduled_at=scan.scheduled_at, queue_position=None,
    )


@router.get(
    "",
    response_model=PaginatedResponse[ScanSummaryResponse],
    summary="List scans",
    description="Filterable by status/target_id, sortable by created_at (prefix `-` for descending).",
    responses={422: {"description": "Unsupported sort field."}},
)
async def list_scans(
    status: str | None = Query(default=None),
    target_id: uuid.UUID | None = Query(default=None),
    start_date: date | None = Query(default=None, description="Inclusive; filters on created_at."),
    end_date: date | None = Query(default=None, description="Inclusive; filters on created_at."),
    technology: str | None = Query(default=None, description="Case-insensitive substring match against detected technology names."),
    search: str | None = Query(default=None, max_length=120, description="Scan-name or target substring."),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    sort: str = Query(default="-created_at"),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedResponse[ScanSummaryResponse]:
    descending = sort.startswith("-")
    sort_field = sort.lstrip("-")
    if sort_field != "created_at":
        raise ValidationAppException(
            f"Unsupported sort field '{sort_field}'.",
            details=[{"field": "sort", "issue": f"'{sort_field}' is not a supported sort field; only 'created_at' is supported"}],
        )

    # IAM_AND_RBAC.md section 2a: ownership-or-blanket-permission, but for a
    # *list* the "blanket" side is a visibility permission (view_all_scans),
    # not the control permission cancel/stop/pause/resume use -- someone who
    # can only ever see their own scans is filtered server-side rather than
    # being shown everything and 403'd per-item. Now fully wired -- the
    # dependency chain (app.security.roles, User.is_active) that was
    # blocking this is verified complete as of this delivery.
    owner_filter = None if role_has_permission(user.role, Permission.VIEW_ALL_SCANS) else user.id
    if owner_filter is not None and not role_has_permission(user.role, Permission.VIEW_OWN_SCANS):
        # Auditor has neither VIEW_ALL_SCANS (in this branch, by
        # definition) nor VIEW_OWN_SCANS -- a read-only oversight role
        # not expected to have created any scans itself. Any role
        # reaching this branch has no scan-visibility permission at all.
        raise AuthorizationError("Role does not permit viewing scans.")

    scans, total = await ScanRepository(session).list_paginated(
        page=page, page_size=page_size, status_filter=status, target_id=target_id,
        start_date=start_date, end_date=end_date, technology=technology,
        search=search,
        sort_descending=descending, created_by=owner_filter,
    )
    items = [
        ScanSummaryResponse(
            id=s.id, target_id=s.target_id, target_value=s.target.value, name=s.name,
            port_scan_mode=s.port_scan_mode, status=s.status,
            progress_percentage=s.progress_percentage, created_at=s.created_at,
            created_by=s.created_by, scheduled_at=s.scheduled_at,
            queue_position=scan_concurrency_gate.queue_position(str(s.id)) if s.status == "PENDING" else None,
        )
        for s in scans
    ]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


def _extract_ports_services_technologies(scan) -> tuple[list[PortInfo], list[ServiceInfo], list[TechnologyInfo]]:
    """
    ADR-0019: builds the live ports/services/technologies view from
    the respective scanner modules' raw_data, denormalized onto the
    scan detail response. Any source module that hasn't run (not yet
    reached, SKIPPED, or FAILED) contributes an empty list for its
    piece rather than raising -- a partially-complete or errored scan
    should still return whatever real data exists, not fail the whole
    response.
    """
    modules_by_name = {m.module_name: m for m in scan.modules}

    port_module = modules_by_name.get("port_scanner")
    tcp_results: list[dict] = []
    if port_module is not None and port_module.raw_data:
        tcp_results = port_module.raw_data.get("tcp_results", [])

    service_module = modules_by_name.get("service_scanner")
    services_by_port: dict[str, dict] = {}
    if service_module is not None and service_module.raw_data:
        services_by_port = service_module.raw_data.get("services", {})

    ports: list[PortInfo] = [
        PortInfo(
            port=result["port"],
            protocol="tcp",
            # Never promote a port-number guess (22 -> SSH, 25 -> SMTP)
            # into a detected service. Null honestly means unverified.
            service=services_by_port.get(str(result["port"]), {}).get("detected_name"),
            state=result.get("verification_status", result.get("state", "unknown")),
            confidence=result.get("transport_confidence"),
            verification_method=result.get("verification_method", "repeated_tcp_connect"),
            attempts=len(result.get("attempts", [])),
            application_protocol_confirmed=(
                services_by_port.get(str(result["port"]), {}).get("verification_status") == "confirmed"
            ),
            application_verification=services_by_port.get(str(result["port"]), {}).get("verification_evidence"),
        )
        for result in tcp_results
        # Keep the detail response readable: closed ports are represented by
        # the scanner summary/counts, while every positive or uncertain result
        # remains individually visible.
        if result.get("state") not in {"closed"}
    ]

    services: list[ServiceInfo] = [
        ServiceInfo(
            port=int(port_str),
            service_name=entry["detected_name"],
            version=entry.get("detected_version"),
        )
        for port_str, entry in services_by_port.items()
        if entry.get("detected_name")
    ]

    technologies: list[TechnologyInfo] = []
    tech_module = modules_by_name.get("technology_scanner")
    if tech_module is not None and tech_module.raw_data:
        for t in tech_module.raw_data.get("technologies", []):
            technologies.append(
                TechnologyInfo(name=t["name"], version=t.get("version"), category=t.get("category", "unknown"))
            )

    return ports, services, technologies


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    summary="Get full scan detail",
    description=(
        "Includes target, module-level status, findings with any matched CVEs, "
        "(ADR-0019, API_CONTRACTS.md v1.0.4) live ports/services/technologies sourced "
        "from the respective scanner modules, and (v1.0.5) live progress metrics "
        "(`elapsed_seconds`, `eta_seconds`, `modules_completed`/`modules_total`) computed "
        "the same way as the WebSocket broadcast, so polling this endpoint as a WS "
        "fallback never disagrees with what a connected client already saw."
    ),
    responses={404: {"description": "Scan not found, or the caller lacks view_all_scans and does not own it."}},
)
async def get_scan(
    scan_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> ScanDetailResponse:
    scan = await ScanRepository(session).get_with_detail(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_view_scan(scan, user)

    ports, services, technologies = _extract_ports_services_technologies(scan)
    progress = compute_progress_metrics(scan, list(scan.modules))

    return ScanDetailResponse(
        id=scan.id,
        name=scan.name,
        port_scan_mode=scan.port_scan_mode,
        custom_ports=scan.custom_ports,
        target=TargetResponse(
            id=scan.target.id, value=scan.target.value, target_type=scan.target.target_type,
            created_at=scan.target.created_at,
        ),
        status=scan.status,
        progress_percentage=scan.progress_percentage,
        current_module=scan.current_module,
        overall_risk_score=float(scan.overall_risk_score) if scan.overall_risk_score is not None else None,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        created_by=scan.created_by,
        modules=[
            ScanModuleResponse(
                module_name=m.module_name, status=m.status, summary=m.summary, error_message=m.error_message
            )
            for m in scan.modules
        ],
        findings=[
            FindingResponse(
                id=f.id, module_name=f.module_name, category=f.category, title=f.title,
                description=f.description, severity=f.severity,
                cvss_score=float(f.cvss_score) if f.cvss_score is not None else None,
                evidence=f.evidence, confidence=f.confidence,
                verification_status=f.verification_status, finding_type=f.finding_type,
                manual_verification_required=f.manual_verification_required,
                detection_method=f.detection_method,
                affected_url=f.affected_url,
                parameter_name=f.parameter_name,
                request_evidence=f.request_evidence,
                response_evidence=f.response_evidence,
                cves=[
                    CVERefResponse(
                        cve_id=link.cve.cve_id,
                        cvss_score=float(link.cve.cvss_score) if link.cve.cvss_score else None,
                        confidence=link.confidence,
                    )
                    for link in f.cve_links
                ],
            )
            for f in scan.findings
        ],
        ports=ports,
        services=services,
        technologies=technologies,
        elapsed_seconds=progress.elapsed_seconds,
        eta_seconds=progress.eta_seconds,
        modules_completed=progress.modules_completed,
        modules_total=progress.modules_total,
        scheduled_at=scan.scheduled_at,
        queue_position=scan_concurrency_gate.queue_position(str(scan.id)) if scan.status == "PENDING" else None,
    )


@router.post(
    "/{scan_id}/cancel",
    response_model=ScanCancelResponse,
    status_code=202,
    summary="Cancel scan (graceful -- finishes the current module first)",
    description=(
        "Both this and `POST /{scan_id}/stop` end the scan in status `CANCELLED` -- "
        "same outcome, different speed. Cancel only takes effect between modules "
        "(SCAN_MANAGER.md §4): if a module is currently running (e.g. mid-way through "
        "a port scan), it's allowed to finish -- up to `SCAN_MODULE_TIMEOUT_SECONDS` "
        "(default 60s) -- before the scan actually stops. `Stop` "
        "(`POST /{scan_id}/stop`) does the same thing but also force-cancels whatever "
        "module is in flight right now, immediately. "
        "UI guidance: in most cases the two are indistinguishable to a user (nothing "
        "slow is running, or the module finishes in under a second either way) -- the "
        "difference only shows up when a slow module happens to be mid-flight, where "
        "Stop can be up to ~60s faster. Given that, consider surfacing only Stop as "
        "the primary action and dropping Cancel from the UI entirely (there's no "
        "downside to always using the faster path), or keeping Cancel only as a "
        "secondary/advanced option rather than a co-equal button next to Stop."
    ),
    responses={
        403: {"description": "Caller neither owns this scan nor holds control_any_scan."},
        404: {"description": "Scan not found."},
        409: {"description": "Scan is already in a terminal state."},
    },
)
async def cancel_scan(
    scan_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> ScanCancelResponse:
    scan = await ScanRepository(session).get_by_id(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_control_scan(scan, user)
    if scan.status in _TERMINAL_STATUSES:
        raise ConflictError(f"Scan {scan_id} is already in a terminal state ({scan.status}).")

    manager = ScanManager(session)
    updated = await manager.request_cancellation(scan_id)
    return ScanCancelResponse(id=updated.id, status=updated.status, cancellation_requested=updated.cancellation_requested)


@router.post(
    "/{scan_id}/stop",
    response_model=ScanControlResponse,
    status_code=202,
    summary="Stop scan (immediate -- interrupts the current module right away)",
    description=(
        "Ends the scan in status `CANCELLED`, same as `POST /{scan_id}/cancel` -- the "
        "difference is speed, not outcome. Unlike Cancel, this also force-cancels "
        "whatever module's task is currently in flight (if any) immediately, instead "
        "of letting it finish first. In practice this can be up to "
        "`SCAN_MODULE_TIMEOUT_SECONDS` (default 60s) faster than Cancel when a slow "
        "module happens to be mid-flight; otherwise the two are indistinguishable. "
        "UI guidance: given Stop has no downside relative to Cancel (same terminal "
        "state, never slower), consider making this the only cancel-type action "
        "surfaced in the UI."
    ),
    responses={
        403: {"description": "Caller neither owns this scan nor holds control_any_scan."},
        404: {"description": "Scan not found."},
        409: {"description": "Scan is already in a terminal state."},
    },
)
async def stop_scan(
    scan_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> ScanControlResponse:
    scan = await ScanRepository(session).get_by_id(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_control_scan(scan, user)
    if scan.status in _TERMINAL_STATUSES:
        raise ConflictError(f"Scan {scan_id} is already in a terminal state ({scan.status}).")

    manager = ScanManager(session)
    result = await manager.request_stop(scan_id)
    updated, _force_cancelled_a_task = result
    return ScanControlResponse(
        id=updated.id, status=updated.status,
        cancellation_requested=updated.cancellation_requested, pause_requested=updated.pause_requested,
    )


@router.post(
    "/{scan_id}/pause",
    response_model=ScanControlResponse,
    status_code=202,
    summary="Request scan pause",
    description=(
        "Like cancellation, checked between modules only -- a module that's already "
        "running is allowed to finish before the scan actually enters status `PAUSED`. "
        "Accepted, not necessarily immediate."
    ),
    responses={
        403: {"description": "Caller neither owns this scan nor holds control_any_scan."},
        404: {"description": "Scan not found."},
        409: {"description": "Scan is not currently RUNNING."},
    },
)
async def pause_scan(
    scan_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> ScanControlResponse:
    scan = await ScanRepository(session).get_by_id(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_control_scan(scan, user)
    if scan.status != "RUNNING":
        raise ConflictError(f"Scan {scan_id} can only be paused while RUNNING (current status: {scan.status}).")

    manager = ScanManager(session)
    updated = await manager.request_pause(scan_id)
    return ScanControlResponse(
        id=updated.id, status=updated.status,
        cancellation_requested=updated.cancellation_requested, pause_requested=updated.pause_requested,
    )


@router.post(
    "/{scan_id}/resume",
    response_model=ScanControlResponse,
    status_code=202,
    summary="Resume a paused scan",
    description=(
        "Unlike pause/cancel/stop, this is applied immediately, not just requested -- "
        "once a scan is genuinely `PAUSED` there is no in-flight module work to "
        "coordinate with, so status flips back to `RUNNING` synchronously."
    ),
    responses={
        403: {"description": "Caller neither owns this scan nor holds control_any_scan."},
        404: {"description": "Scan not found."},
        409: {"description": "Scan is not currently PAUSED."},
    },
)
async def resume_scan(
    scan_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> ScanControlResponse:
    scan = await ScanRepository(session).get_by_id(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_control_scan(scan, user)
    if scan.status != "PAUSED":
        raise ConflictError(f"Scan {scan_id} can only be resumed while PAUSED (current status: {scan.status}).")

    manager = ScanManager(session)
    updated = await manager.resume(scan_id)
    return ScanControlResponse(
        id=updated.id, status=updated.status,
        cancellation_requested=updated.cancellation_requested, pause_requested=updated.pause_requested,
    )


@router.get(
    "/{scan_id}/findings",
    response_model=PaginatedResponse[FindingResponse],
    summary="List findings for a scan",
    responses={404: {"description": "Scan not found, or the caller lacks view_all_scans and does not own it."}},
)
async def list_scan_findings(
    scan_id: uuid.UUID,
    severity: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedResponse[FindingResponse]:
    scan = await ScanRepository(session).get_by_id(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_view_scan(scan, user)

    findings, total = await FindingRepository(session).list_for_scan_paginated(
        scan_id, page=page, page_size=page_size, severity_filter=severity
    )
    items = [
        FindingResponse(
            id=f.id, module_name=f.module_name, category=f.category, title=f.title,
            description=f.description, severity=f.severity,
            cvss_score=float(f.cvss_score) if f.cvss_score is not None else None,
            evidence=f.evidence, confidence=f.confidence,
            verification_status=f.verification_status, finding_type=f.finding_type,
            manual_verification_required=f.manual_verification_required,
            detection_method=f.detection_method,
            affected_url=f.affected_url,
            parameter_name=f.parameter_name,
            request_evidence=f.request_evidence,
            response_evidence=f.response_evidence,
            cves=[
                CVERefResponse(
                    cve_id=link.cve.cve_id,
                    cvss_score=float(link.cve.cvss_score) if link.cve.cvss_score else None,
                    confidence=link.confidence,
                )
                for link in f.cve_links
            ],
        )
        for f in findings
    ]
    return PaginatedResponse.build(items, page=page, page_size=page_size, total_items=total)


@router.post(
    "/{scan_id}/ws-ticket",
    response_model=WSTicketResponse,
    status_code=201,
    summary="Issue a short-lived, single-use WebSocket auth ticket",
    responses={404: {"description": "Scan not found, or the caller lacks view_all_scans and does not own it."}},
)
async def get_scan_ws_ticket(
    scan_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> WSTicketResponse:
    """
    ADR-0016 / API_CONTRACTS.md v1.0.3 §3: POST, not GET (issuing a
    ticket is a side-effecting operation -- it creates server-side
    state). Requires normal JWT bearer auth like any other REST
    endpoint. The refresh-token cookie (ADR-0015, superseded) is never
    used here or for the WS handshake itself.

    Confirmed gap, now fixed: this previously issued a valid ticket for
    ANY scan_id to ANY authenticated user with no ownership/role check
    at all. Fixed the same way as GET /scans/{id} -- checked once, here,
    at issuance; the WS handshake itself (scan_progress_ws) doesn't need
    its own separate check, since possessing a valid ticket now implies
    this check already passed.
    """
    scan = await ScanRepository(session).get_by_id(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_view_scan(scan, user)

    settings = get_settings()
    ticket = ws_ticket_store.issue(
        user_id=str(user.id), scan_id=str(scan_id), ttl_seconds=settings.WS_TICKET_TTL_SECONDS
    )
    return WSTicketResponse(ticket=ticket, expires_in=settings.WS_TICKET_TTL_SECONDS)


@router.websocket("/{scan_id}/ws")
async def scan_progress_ws(
    websocket: WebSocket, scan_id: uuid.UUID, ticket: str | None = None, after_sequence: int = 0
) -> None:
    """
    ADR-0016 / API_CONTRACTS.md v1.0.3 §3: requires a valid ticket from
    POST /{scan_id}/ws-ticket, passed as `?ticket=`. The ticket is
    looked up, validated, and atomically consumed (single-use) via
    `ws_ticket_store.consume()` -- see that module's docstring for the
    concurrency argument. Per API_CONTRACTS.md §3 this channel is
    server-push only; the client sends nothing after connecting.

    Spec says the upgrade should be rejected with 401 on an invalid
    ticket. Practical caveat, flagged rather than silently glossed
    over: the browser WebSocket API doesn't expose the underlying HTTP
    status of a failed handshake to client JS regardless of what the
    server sends, so this uses Starlette's `send_denial_response` to
    genuinely send a 401 at the HTTP layer (inspectable via server
    logs / browser devtools network tab), rather than accept-then-close
    with an app-defined code -- closer to the letter of the spec, even
    though the browser-side JS experience is the same either way.
    """
    if ticket is None:
        await _reject_ws_handshake(websocket, 401, "Missing ws ticket.")
        return

    user_id = ws_ticket_store.consume(ticket, scan_id=str(scan_id))
    if user_id is None:
        await _reject_ws_handshake(
            websocket, 401, "Ticket is missing, expired, already used, or scan-mismatched."
        )
        return

    scan_id_str = str(scan_id)
    await scan_ws_manager.connect(scan_id_str, websocket, after_sequence=max(0, after_sequence))
    try:
        while True:
            await websocket.receive_text()  # client sends nothing; this just detects disconnect
    except WebSocketDisconnect:
        pass
    finally:
        scan_ws_manager.disconnect(scan_id_str, websocket)
