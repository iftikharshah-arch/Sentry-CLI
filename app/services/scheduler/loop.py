"""
Background Scheduler execution loop (Claude B). This is the piece
docs/SCHEDULING_API_CONTRACT.md's own CRUD-layer contract explicitly
scoped out as "a separate periodic-task component" -- the thing that
actually reads due `Schedule` rows and triggers a scan, as opposed to
app/api/v1/schedules.py, which only manages Schedule rows.

Deliberately does NOT touch app/services/scan_manager/orchestrator.py
(locked, per docs/SCAN_MANAGER.md) -- a due schedule calls the exact
same ScanManager.create_scan + run_orchestration path
app/api/v1/scans.py's create_scan endpoint calls for an immediate
manual scan. The orchestrator has no awareness a schedule triggered it.
"""

import asyncio
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.ext.asyncio import async_sessionmaker

from app.config.settings import get_settings
from app.core.logging import get_logger
from app.models.schedule import Schedule
from app.repositories.asset_repository import AssetRepository
from app.repositories.schedule_repository import ScheduleRepository
from app.repositories.target_repository import TargetRepository
from app.repositories.user_repository import UserRepository
from app.security.roles import Permission, role_has_permission
from app.engine.security.target_validation import validate_target_submission
from app.services.notifications.event_types import NotificationEventType
from app.services.notifications.notification_service import NotificationService
from app.services.scan_manager.orchestrator import ScanManager
from app.services.scheduler.recurrence import compute_next_run_at, compute_retry_backoff_seconds

logger = get_logger("app.services.scheduler")

# Mirrors app/api/v1/scans.py's own _background_scan_tasks pattern, but
# kept as our own separate set rather than importing that module-
# private one -- Scheduling and Scan Orchestration are different
# ownership domains (see this module's docstring); reaching into
# another module's leading-underscore internals would blur that
# boundary even though the pattern itself is worth mirroring exactly.
_background_scheduler_tasks: set[asyncio.Task] = set()


def start_scheduler_loop(session_factory: async_sessionmaker) -> asyncio.Task:
    """
    Called once from main.py's lifespan startup, mirroring
    reschedule_pending_scans's own call shape exactly. Returns the
    asyncio.Task running the loop, purely so callers/tests can
    reference/cancel it -- production startup code fires it and moves
    on, same as that function.
    """
    task = asyncio.create_task(_loop(session_factory))
    _background_scheduler_tasks.add(task)
    task.add_done_callback(_background_scheduler_tasks.discard)
    logger.info("scheduler_loop_started", extra={"poll_interval_seconds": get_settings().SCHEDULER_POLL_INTERVAL_SECONDS})
    return task


async def stop_scheduler_loop() -> None:
    """
    Called once from main.py's lifespan, after `yield`, mirroring
    shutdown_scan_orchestration's shape. Cancels the poll loop itself;
    deliberately does NOT cancel in-flight _trigger_due_schedule tasks
    (each of those already fires its own tracked run_orchestration
    background task via the normal scan-creation path, and
    shutdown_scan_orchestration -- called separately, for the scan
    domain -- already handles interrupting those). This function only
    owns stopping future polling, not scans already in flight.
    """
    tasks = [t for t in _background_scheduler_tasks if not t.done()]
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


async def _loop(session_factory: async_sessionmaker) -> None:
    interval = get_settings().SCHEDULER_POLL_INTERVAL_SECONDS
    while True:
        try:
            await _poll_once(session_factory)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Best-effort, matching shutdown_scan_orchestration's own
            # "don't let an infra hiccup during one tick kill the
            # entire scheduler" posture -- log and try again next tick
            # rather than let one bad poll take the whole loop down.
            logger.exception("scheduler_poll_failed")
        await asyncio.sleep(interval)


async def _poll_once(session_factory: async_sessionmaker) -> None:
    now = datetime.now(timezone.utc)
    async with session_factory() as session:
        due = await ScheduleRepository(session).due_schedules(now=now)

        # Push run_at forward (or mark completed) BEFORE firing any
        # trigger, in the same transaction as the read above -- so if
        # this tick takes longer than SCHEDULER_POLL_INTERVAL_SECONDS,
        # the next tick's due_schedules() query won't see these rows
        # again and double-fire them. The scan itself may still be
        # running when the NEXT poll happens; that's fine, this only
        # prevents re-triggering the same due occurrence twice.
        claimed: list[Schedule] = []
        for schedule in due:
            next_run_at = compute_next_run_at(
                recurrence_type=schedule.recurrence_type, cron_expression=schedule.cron_expression, current_run_at=schedule.run_at
            )
            if next_run_at is None:
                schedule.status = "completed"
            else:
                schedule.run_at = next_run_at
            claimed.append(schedule)
        await session.commit()

    if claimed:
        logger.info("scheduler_tick_claimed_due_schedules", extra={"count": len(claimed)})

    for schedule in claimed:
        task = asyncio.create_task(_trigger_due_schedule(schedule.id, session_factory))
        _background_scheduler_tasks.add(task)
        task.add_done_callback(_background_scheduler_tasks.discard)


async def _trigger_due_schedule(schedule_id: uuid.UUID, session_factory: async_sessionmaker) -> None:
    """
    One schedule's trigger-and-track lifecycle. Split from _poll_once
    so each due schedule's scan creation/orchestration runs
    concurrently with the others, not serialized one after another
    within a single tick.
    """
    async with session_factory() as session:
        schedule_repo = ScheduleRepository(session)
        schedule = await schedule_repo.get_by_id_eager(schedule_id)
        if schedule is None:
            return  # deleted between claim and trigger; nothing to do

        owner = await UserRepository(session).get_by_id(schedule.owner_id)
        if owner is None or not owner.is_active or not role_has_permission(owner.role, Permission.RUN_SCANS):
            await _record_trigger_failure(schedule, session, reason="owner is inactive or no longer permitted to run scans")
            return

        asset = await AssetRepository(session).get_by_id_eager(schedule.asset_id)
        if asset is None or asset.is_archived or asset.owner_id != schedule.owner_id:
            # Trigger-start failure (see this module's docstring and
            # Schedule.retry_count's own docs -- this is "couldn't even
            # start," not "the scan itself failed"). Same archived-asset
            # rule as create time (SCHEDULING_API_CONTRACT.md), applied
            # again here since an asset can be archived AFTER a
            # schedule targeting it already exists.
            await _record_trigger_failure(schedule, session, reason="asset missing or archived")
            return

        target = await TargetRepository(session).get_by_id(asset.target_id)
        if target is None or target.created_by != schedule.owner_id:
            await _record_trigger_failure(schedule, session, reason="target missing")
            return

        try:
            validated = await validate_target_submission(target.value)
        except Exception as exc:
            await _record_trigger_failure(schedule, session, reason=f"target re-validation failed: {exc}")
            return

        manager = ScanManager(session)
        scan = await manager.create_scan(target_id=target.id, created_by=schedule.owner_id, scheduled_at=None)

        schedule.last_run_scan_id = scan.id
        schedule.last_run_at = datetime.now(timezone.utc)
        schedule.last_run_status = scan.status  # "PENDING" at this instant; corrected below once terminal
        schedule.retry_count = 0  # successful trigger resets the trigger-failure counter

        # In-app notification: "your scheduled scan started" -- distinct
        # from the SCAN_COMPLETED notification the orchestrator fires
        # later on the same scan (that one comes from run_orchestration,
        # called below, outside this session). notify() only flushes
        # (see NotificationService's own docstring), so it rides on the
        # commit immediately after this.
        await NotificationService(session).notify(
            user_id=schedule.owner_id,
            event_type=NotificationEventType.SCHEDULED_SCAN_STARTED,
            title=f"Scheduled scan started: {target.value}",
            link=f"/scans/{scan.id}",
            metadata={"scan_id": str(scan.id), "schedule_id": str(schedule.id), "target_value": target.value},
        )

        await session.commit()

        logger.info("scheduler_triggered_scan", extra={"schedule_id": str(schedule.id), "scan_id": str(scan.id)})

    # Deliberately OUTSIDE the `async with session_factory()` block
    # above: run_orchestration owns the scan's full lifecycle and
    # needs to run for as long as the scan takes, not be tied to a
    # session opened just for the trigger bookkeeping. Mirrors
    # app/api/v1/scans.py's own _run_background_orchestration doing the
    # same session-per-call thing, not sharing the triggering session.
    await _run_orchestration_and_record(schedule_id, scan.id, validated, session_factory)


async def _run_orchestration_and_record(schedule_id: uuid.UUID, scan_id: uuid.UUID, validated, session_factory: async_sessionmaker) -> None:
    async with session_factory() as session:
        await ScanManager(session).run_orchestration(scan_id, validated.value, validated.target_type.value, validated.resolved_ip)
        # run_orchestration always resolves the Scan to a terminal
        # status by the time it returns (it catches its own exceptions
        # and sets FAILED internally -- see that method's own
        # docstring), so re-fetching here is safe: there's always a
        # real terminal status to record, never "still running."
        scan = await _local_scan_repo(session).get_by_id(scan_id)

    async with session_factory() as session:
        schedule = await ScheduleRepository(session).get_by_id(schedule_id)
        if schedule is not None and scan is not None:
            schedule.last_run_status = scan.status
            await session.commit()


def _local_scan_repo(session):
    from app.repositories.scan_repository import ScanRepository  # local import: avoids a module-level cycle

    return ScanRepository(session)


async def _record_trigger_failure(schedule: Schedule, session, *, reason: str) -> None:
    settings = get_settings()
    schedule.retry_count += 1
    logger.warning(
        "scheduler_trigger_failed",
        extra={"schedule_id": str(schedule.id), "reason": reason, "retry_count": schedule.retry_count},
    )
    if schedule.retry_count >= settings.SCHEDULER_MAX_RETRY_COUNT:
        # Give up rather than retry forever on a schedule that can
        # never succeed (e.g. its asset was deleted) -- paused, not
        # cancelled, so the owner can see it stalled and fix/resume it
        # rather than have it silently disappear into "cancelled."
        schedule.status = "paused"
        logger.warning("scheduler_trigger_giving_up", extra={"schedule_id": str(schedule.id)})
    else:
        backoff = compute_retry_backoff_seconds(retry_count=schedule.retry_count, base_seconds=settings.SCHEDULER_RETRY_BACKOFF_BASE_SECONDS)
        schedule.run_at = datetime.now(timezone.utc) + timedelta(seconds=backoff)
    await session.commit()
