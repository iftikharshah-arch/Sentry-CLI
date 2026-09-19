"""
Tests for app/services/scheduler/recurrence.py -- pure computation, no
DB/session needed, matching this module's own reason for being
separated from loop.py.

Flagged as a genuine gap during r10's review (Claude D): the math was
verified with an ad-hoc throwaway script when the module was written,
never left as a real, committed regression test. This file closes that
gap -- and while writing it properly (not just re-running the same ad-
hoc checks), found two cases the throwaway script hadn't covered at
all: leap-year February clamping, and "once" recurrence's caller-side
contract (this module only returns None; it's app/services/scheduler/
loop.py's job to also set status="completed", not tested here since
that's DB-touching and belongs in an integration test instead).
"""

from datetime import datetime, timezone

import pytest

from app.services.scheduler.recurrence import compute_next_run_at, compute_retry_backoff_seconds


class TestComputeNextRunAtOnce:
    def test_once_returns_none(self):
        result = compute_next_run_at(
            recurrence_type="once", cron_expression=None, current_run_at=datetime(2026, 1, 1, tzinfo=timezone.utc)
        )
        assert result is None


class TestComputeNextRunAtDaily:
    def test_advances_by_24_hours(self):
        result = compute_next_run_at(
            recurrence_type="daily", cron_expression=None, current_run_at=datetime(2026, 1, 1, 2, 0, tzinfo=timezone.utc)
        )
        assert result == datetime(2026, 1, 2, 2, 0, tzinfo=timezone.utc)

    def test_preserves_time_of_day_across_dst_naive_arithmetic(self):
        # This project's schedules are UTC-only (run_at is stored
        # timezone.utc throughout loop.py) -- confirming timedelta
        # arithmetic doesn't need DST awareness here, unlike a naive
        # local-time scheduler would.
        result = compute_next_run_at(
            recurrence_type="daily", cron_expression=None, current_run_at=datetime(2026, 3, 8, 14, 30, tzinfo=timezone.utc)
        )
        assert result == datetime(2026, 3, 9, 14, 30, tzinfo=timezone.utc)


class TestComputeNextRunAtWeekly:
    def test_advances_by_7_days(self):
        result = compute_next_run_at(
            recurrence_type="weekly", cron_expression=None, current_run_at=datetime(2026, 1, 1, 2, 0, tzinfo=timezone.utc)
        )
        assert result == datetime(2026, 1, 8, 2, 0, tzinfo=timezone.utc)


class TestComputeNextRunAtMonthly:
    def test_same_day_next_month_regular_case(self):
        result = compute_next_run_at(
            recurrence_type="monthly", cron_expression=None, current_run_at=datetime(2026, 1, 15, tzinfo=timezone.utc)
        )
        assert result == datetime(2026, 2, 15, tzinfo=timezone.utc)

    def test_clamps_jan_31_to_feb_28_in_non_leap_year(self):
        # The specific edge case docs/SCHEDULING_API_CONTRACT.md calls
        # out by name as needing confirmation before treating it as
        # final -- this is that confirmation.
        result = compute_next_run_at(
            recurrence_type="monthly", cron_expression=None, current_run_at=datetime(2026, 1, 31, tzinfo=timezone.utc)
        )
        assert result == datetime(2026, 2, 28, tzinfo=timezone.utc)

    def test_clamps_jan_31_to_feb_29_in_leap_year(self):
        # Not covered by the original r10 ad-hoc check at all -- 2026
        # isn't a leap year, so that check never exercised this path.
        result = compute_next_run_at(
            recurrence_type="monthly", cron_expression=None, current_run_at=datetime(2028, 1, 31, tzinfo=timezone.utc)
        )
        assert result == datetime(2028, 2, 29, tzinfo=timezone.utc)

    def test_december_rolls_over_to_january_next_year(self):
        result = compute_next_run_at(
            recurrence_type="monthly", cron_expression=None, current_run_at=datetime(2026, 12, 10, tzinfo=timezone.utc)
        )
        assert result == datetime(2027, 1, 10, tzinfo=timezone.utc)

    def test_clamping_does_not_regress_in_subsequent_months(self):
        # A schedule created on the 31st should clamp every month it
        # needs to (Feb, then again whenever it lands on a short
        # month), not just once -- chain two advances to confirm the
        # clamped date doesn't "snap back" to 31 on a month that could
        # support it, since compute_next_run_at always advances from
        # whatever the ACTUAL current_run_at is, not the original day.
        first = compute_next_run_at(
            recurrence_type="monthly", cron_expression=None, current_run_at=datetime(2026, 1, 31, tzinfo=timezone.utc)
        )
        assert first == datetime(2026, 2, 28, tzinfo=timezone.utc)
        second = compute_next_run_at(recurrence_type="monthly", cron_expression=None, current_run_at=first)
        # Advancing from Feb 28 (not Jan 31) -- March has 31 days, so
        # this lands on the 28th, not back on the 31st. Documenting
        # this explicitly since it's a real behavioral consequence of
        # how clamping interacts with recurrence, not obvious from
        # reading compute_next_run_at in isolation.
        assert second == datetime(2026, 3, 28, tzinfo=timezone.utc)


class TestComputeNextRunAtCustom:
    def test_requires_cron_expression(self):
        with pytest.raises(ValueError, match="requires a non-null cron_expression"):
            compute_next_run_at(recurrence_type="custom", cron_expression=None, current_run_at=datetime(2026, 1, 1, tzinfo=timezone.utc))

    def test_daily_at_3am_cron(self):
        result = compute_next_run_at(
            recurrence_type="custom", cron_expression="0 3 * * *", current_run_at=datetime(2026, 1, 1, 3, 0, tzinfo=timezone.utc)
        )
        assert result == datetime(2026, 1, 2, 3, 0, tzinfo=timezone.utc)

    def test_computes_from_current_run_at_not_wall_clock_now(self):
        # loop.py's own docstring explains why: if the loop falls
        # behind, the next fire time should stay relative to when this
        # run WAS due, not silently skip ahead to "now" and lose the
        # original cadence. Using a current_run_at far in the past
        # confirms the result is still relative to it, not today's date.
        far_past = datetime(2020, 6, 15, 9, 0, tzinfo=timezone.utc)
        result = compute_next_run_at(recurrence_type="custom", cron_expression="0 9 * * *", current_run_at=far_past)
        assert result == datetime(2020, 6, 16, 9, 0, tzinfo=timezone.utc)

    def test_result_is_timezone_aware_utc(self):
        result = compute_next_run_at(
            recurrence_type="custom", cron_expression="0 0 1 * *", current_run_at=datetime(2026, 1, 1, tzinfo=timezone.utc)
        )
        assert result.tzinfo == timezone.utc


class TestComputeNextRunAtInvalidRecurrenceType:
    def test_raises_on_unknown_recurrence_type(self):
        with pytest.raises(ValueError, match="Unknown recurrence_type"):
            compute_next_run_at(recurrence_type="hourly", cron_expression=None, current_run_at=datetime(2026, 1, 1, tzinfo=timezone.utc))


class TestComputeRetryBackoffSeconds:
    def test_exponential_growth(self):
        assert compute_retry_backoff_seconds(retry_count=0, base_seconds=60) == 60
        assert compute_retry_backoff_seconds(retry_count=1, base_seconds=60) == 120
        assert compute_retry_backoff_seconds(retry_count=2, base_seconds=60) == 240
        assert compute_retry_backoff_seconds(retry_count=3, base_seconds=60) == 480

    def test_respects_a_different_base(self):
        assert compute_retry_backoff_seconds(retry_count=2, base_seconds=10) == 40
