"""
Recurrence advancement -- pure computation, no I/O, kept separate from
loop.py so it's independently testable. Per docs/SCHEDULING_API_CONTRACT.md's
"Recurrence semantics" table.
"""

from calendar import monthrange
from datetime import datetime, timedelta, timezone

from croniter import croniter


def compute_next_run_at(*, recurrence_type: str, cron_expression: str | None, current_run_at: datetime) -> datetime | None:
    """
    Returns the next `run_at`, or None if this schedule has no further
    runs (recurrence_type="once" -- the caller is responsible for also
    setting status="completed" in that case, this function only
    computes the timestamp).
    """
    if recurrence_type == "once":
        return None
    if recurrence_type == "daily":
        return current_run_at + timedelta(days=1)
    if recurrence_type == "weekly":
        return current_run_at + timedelta(days=7)
    if recurrence_type == "monthly":
        return _add_one_calendar_month(current_run_at)
    if recurrence_type == "custom":
        if not cron_expression:
            # Matches the DB CHECK constraint (ck_schedules_cron_expression_matches_recurrence)
            # -- should be unreachable via the API, but fail loudly
            # rather than silently if it ever is.
            raise ValueError("recurrence_type='custom' requires a non-null cron_expression")
        # base=current_run_at, not datetime.now(): if the loop is
        # running behind (poll interval, or the process was down for a
        # while), the next fire time should still be computed relative
        # to when this run WAS due, not "now" -- otherwise a schedule
        # that's fallen behind would keep skipping ahead to whatever
        # time the loop happens to catch up, silently losing the
        # original cadence.
        return croniter(cron_expression, current_run_at).get_next(datetime).replace(tzinfo=timezone.utc)
    raise ValueError(f"Unknown recurrence_type '{recurrence_type}'")


def _add_one_calendar_month(dt: datetime) -> datetime:
    """
    Same day-of-month next month; clamps to that month's last day if
    it doesn't have one (e.g. Jan 31 -> Feb 28/29), per
    docs/SCHEDULING_API_CONTRACT.md's own documented convention for
    this exact ambiguity.
    """
    year = dt.year + (1 if dt.month == 12 else 0)
    month = 1 if dt.month == 12 else dt.month + 1
    last_day_of_target_month = monthrange(year, month)[1]
    day = min(dt.day, last_day_of_target_month)
    return dt.replace(year=year, month=month, day=day)


def compute_retry_backoff_seconds(*, retry_count: int, base_seconds: int) -> int:
    """Exponential backoff: base * 2^retry_count, uncapped by this
    function -- callers should compare against SCHEDULER_MAX_RETRY_COUNT
    separately to decide whether to give up rather than keep backing off."""
    return base_seconds * (2**retry_count)
