"""
Integration tests for dashboard endpoints (API_CONTRACTS.md section 7).
Confirmed running against a real Postgres as part of the full suite.
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession


async def _seed_scan_with_findings(
    db_session: AsyncSession,
    admin_user,
    *,
    risk_score: float,
    severities: list[str],
    open_ports: list[int],
    completed_at: datetime,
    created_at: datetime | None = None,
    technologies: list[dict] | None = None,
) -> uuid.UUID:
    """
    Seeds one fully-completed scan directly via the DB session (fast,
    deterministic), rather than running a real scan end-to-end (slow,
    non-deterministic content) -- the real end-to-end path is already
    covered by test_scans.py/test_reports.py.

    `created_at`/`technologies` are optional, defaulting to preserve
    exact prior behavior (created_at left to the model's own default;
    no technology_scanner module seeded) -- added for
    average_scan_time_seconds/most_vulnerable_technology coverage
    without touching any existing caller of this helper.
    """
    from app.models.finding import Finding
    from app.models.scan import Scan
    from app.models.scan_module import ScanModule
    from app.models.target import Target

    target = Target(value=f"target-{uuid.uuid4().hex[:8]}.example.com", target_type="domain", created_by=admin_user.id)
    db_session.add(target)
    await db_session.flush()

    scan = Scan(
        target_id=target.id, created_by=admin_user.id, status="COMPLETED", progress_percentage=100,
        overall_risk_score=risk_score, completed_at=completed_at,
    )
    if created_at is not None:
        scan.created_at = created_at
    db_session.add(scan)
    await db_session.flush()

    port_module = ScanModule(
        scan_id=scan.id, module_name="port_scanner", order_index=1, status="COMPLETED",
        raw_data={"open_ports": open_ports, "scanned_ports": open_ports},
    )
    db_session.add(port_module)
    await db_session.flush()

    if technologies is not None:
        db_session.add(
            ScanModule(
                scan_id=scan.id, module_name="technology_scanner", order_index=2, status="COMPLETED",
                raw_data={"base_url": f"https://{target.value}", "technologies": technologies},
            )
        )
        await db_session.flush()

    for severity in severities:
        db_session.add(
            Finding(
                scan_id=scan.id, scan_module_id=port_module.id, module_name="port_scanner",
                category="open_port", title=f"{severity} finding", description="seeded for dashboard test",
                severity=severity,
            )
        )
    await db_session.commit()
    return scan.id


class TestDashboardSummary:
    @pytest.mark.asyncio
    async def test_summary_with_no_scans_returns_zeroed_response(self, client: AsyncClient, auth_headers: dict):
        response = await client.get("/api/v1/dashboard/summary", headers=auth_headers)
        assert response.status_code == 200
        body = response.json()
        assert body["total_scans"] == 0
        assert body["average_risk_score"] is None
        assert body["severity_distribution"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        assert body["open_ports_last_scan"] == 0
        assert body["recent_scans"] == []
        assert body["recent_activity"] == []
        assert body["average_scan_time_seconds"] is None
        assert body["most_vulnerable_technology"] is None

    @pytest.mark.asyncio
    async def test_requires_authentication(self, client: AsyncClient):
        response = await client.get("/api/v1/dashboard/summary")
        assert response.status_code in (401, 403)

    @pytest.mark.asyncio
    async def test_aggregates_match_real_seeded_data(
        self, client: AsyncClient, auth_headers: dict, db_session: AsyncSession, admin_user
    ):
        now = datetime.now(timezone.utc)
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=4.0, severities=["low", "medium"],
            open_ports=[80, 443], completed_at=now - timedelta(hours=2),
        )
        second_scan_id = await _seed_scan_with_findings(
            db_session, admin_user, risk_score=8.0, severities=["critical", "high", "high"],
            open_ports=[22, 80, 443], completed_at=now - timedelta(hours=1),
        )

        response = await client.get("/api/v1/dashboard/summary", headers=auth_headers)
        assert response.status_code == 200
        body = response.json()

        assert body["total_scans"] == 2
        # (4.0 + 8.0) / 2 = 6.0
        assert body["average_risk_score"] == 6.0
        assert body["severity_distribution"] == {"critical": 1, "high": 2, "medium": 1, "low": 1, "info": 0}
        # Most recently *completed* scan is the second one (3 ports), not creation order.
        assert body["open_ports_last_scan"] == 3
        assert len(body["recent_scans"]) == 2
        assert all(scan["target_value"].endswith(".example.com") for scan in body["recent_scans"])
        assert len(body["recent_activity"]) == 2
        assert body["recent_activity"][0]["scan_id"] == str(second_scan_id)
        assert body["recent_activity"][0]["type"] == "scan_completed"

    @pytest.mark.asyncio
    async def test_scans_without_risk_score_excluded_from_average(
        self, client: AsyncClient, auth_headers: dict, db_session: AsyncSession, admin_user
    ):
        """A scan with no overall_risk_score yet must not drag the average toward 0."""
        now = datetime.now(timezone.utc)
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=10.0, severities=[], open_ports=[], completed_at=now,
        )
        from app.models.scan import Scan
        from app.models.target import Target

        target = Target(value="no-risk-score.example.com", target_type="domain", created_by=admin_user.id)
        db_session.add(target)
        await db_session.flush()
        db_session.add(
            Scan(
                target_id=target.id, created_by=admin_user.id, status="COMPLETED", progress_percentage=100,
                overall_risk_score=None, completed_at=now,
            )
        )
        await db_session.commit()

        response = await client.get("/api/v1/dashboard/summary", headers=auth_headers)
        body = response.json()
        assert body["total_scans"] == 2
        assert body["average_risk_score"] == 10.0  # not 5.0 -- the NULL-score scan is excluded, not counted as 0


class TestRiskTrends:
    @pytest.mark.asyncio
    async def test_default_range_is_accepted(self, client: AsyncClient, auth_headers: dict):
        response = await client.get("/api/v1/dashboard/risk-trends", headers=auth_headers)
        assert response.status_code == 200
        assert "points" in response.json()

    @pytest.mark.asyncio
    async def test_custom_range_is_accepted(self, client: AsyncClient, auth_headers: dict):
        response = await client.get("/api/v1/dashboard/risk-trends?range=7d", headers=auth_headers)
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_invalid_range_returns_422(self, client: AsyncClient, auth_headers: dict):
        response = await client.get("/api/v1/dashboard/risk-trends?range=notarange", headers=auth_headers)
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_requires_authentication(self, client: AsyncClient):
        response = await client.get("/api/v1/dashboard/risk-trends")
        assert response.status_code in (401, 403)

    @pytest.mark.asyncio
    async def test_points_grouped_by_completion_day_match_seeded_data(
        self, client: AsyncClient, auth_headers: dict, db_session: AsyncSession, admin_user
    ):
        today = datetime.now(timezone.utc)
        yesterday = today - timedelta(days=1)
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=2.0, severities=[], open_ports=[], completed_at=yesterday,
        )
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=6.0, severities=[], open_ports=[], completed_at=today,
        )

        response = await client.get("/api/v1/dashboard/risk-trends?range=30d", headers=auth_headers)
        assert response.status_code == 200
        points = {p["date"]: p["average_risk_score"] for p in response.json()["points"]}
        assert points[yesterday.date().isoformat()] == 2.0
        assert points[today.date().isoformat()] == 6.0

    @pytest.mark.asyncio
    async def test_range_excludes_scans_outside_window(
        self, client: AsyncClient, auth_headers: dict, db_session: AsyncSession, admin_user
    ):
        old_date = datetime.now(timezone.utc) - timedelta(days=60)
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=9.0, severities=[], open_ports=[], completed_at=old_date,
        )

        response = await client.get("/api/v1/dashboard/risk-trends?range=7d", headers=auth_headers)
        assert response.status_code == 200
        dates = [p["date"] for p in response.json()["points"]]
        assert old_date.date().isoformat() not in dates


class TestAverageScanTimeSeconds:
    @pytest.mark.asyncio
    async def test_computed_from_created_and_completed_timestamps(
        self, client: AsyncClient, auth_headers: dict, db_session: AsyncSession, admin_user
    ):
        now = datetime.now(timezone.utc)
        # 100s and 200s durations -> average 150s.
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=1.0, severities=[], open_ports=[],
            created_at=now - timedelta(seconds=100), completed_at=now,
        )
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=1.0, severities=[], open_ports=[],
            created_at=now - timedelta(seconds=200), completed_at=now,
        )

        response = await client.get("/api/v1/dashboard/summary", headers=auth_headers)
        assert response.status_code == 200
        assert response.json()["average_scan_time_seconds"] == 150.0


class TestMostVulnerableTechnology:
    @pytest.mark.asyncio
    async def test_highest_total_finding_count_wins(
        self, client: AsyncClient, auth_headers: dict, db_session: AsyncSession, admin_user
    ):
        now = datetime.now(timezone.utc)
        # nginx: 1 finding. WordPress: 3 findings (across two scans).
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=1.0, severities=["low"], open_ports=[],
            completed_at=now, technologies=[{"name": "nginx", "version": "1.18.0", "category": "web_server"}],
        )
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=1.0, severities=["high", "medium"], open_ports=[],
            completed_at=now, technologies=[{"name": "WordPress", "version": None, "category": "cms"}],
        )
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=1.0, severities=["low"], open_ports=[],
            completed_at=now, technologies=[{"name": "WordPress", "version": None, "category": "cms"}],
        )

        response = await client.get("/api/v1/dashboard/summary", headers=auth_headers)
        assert response.status_code == 200
        assert response.json()["most_vulnerable_technology"] == "WordPress"

    @pytest.mark.asyncio
    async def test_scans_with_findings_but_no_detected_technology_dont_crash(
        self, client: AsyncClient, auth_headers: dict, db_session: AsyncSession, admin_user
    ):
        await _seed_scan_with_findings(
            db_session, admin_user, risk_score=1.0, severities=["high"], open_ports=[],
            completed_at=datetime.now(timezone.utc),
            # technologies=None (default) -- no technology_scanner module at all
        )
        response = await client.get("/api/v1/dashboard/summary", headers=auth_headers)
        assert response.status_code == 200
        assert response.json()["most_vulnerable_technology"] is None
