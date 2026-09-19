"""
RBAC on dashboard endpoints (IAM_AND_RBAC.md section 2a) -- owner_id
scoping added to every DashboardRepository method. Previously every
aggregate was org-wide regardless of caller; a Standard User's
dashboard showed totals/severity distribution/recent activity across
every user's scans.

Reuses _seed_scan_with_findings from test_dashboard.py rather than
duplicating it -- despite the parameter being named `admin_user` there,
it only ever uses `.id` off whatever's passed in, so it works
unchanged for any user fixture.
"""

from datetime import datetime, timedelta, timezone

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.integration.test_dashboard import _seed_scan_with_findings


class TestDashboardSummaryScoping:
    @pytest.mark.asyncio
    async def test_standard_user_sees_only_own_scans(
        self, client: AsyncClient, standard_user_headers: dict, standard_user,
        security_analyst_user, db_session: AsyncSession,
    ):
        now = datetime.now(timezone.utc)
        await _seed_scan_with_findings(
            db_session, security_analyst_user, risk_score=9.0, severities=["critical"],
            open_ports=[443], completed_at=now,
        )
        own_id = await _seed_scan_with_findings(
            db_session, standard_user, risk_score=1.0, severities=["low"],
            open_ports=[80], completed_at=now,
        )

        response = await client.get("/api/v1/dashboard/summary", headers=standard_user_headers)
        assert response.status_code == 200
        body = response.json()

        assert body["total_scans"] == 1  # not 2 -- security_analyst_user's scan is invisible
        assert body["average_risk_score"] == 1.0  # not 5.0 (the average of both)
        assert body["severity_distribution"] == {"critical": 0, "high": 0, "medium": 0, "low": 1, "info": 0}
        assert len(body["recent_scans"]) == 1
        assert body["recent_scans"][0]["id"] == str(own_id)

    @pytest.mark.asyncio
    async def test_security_analyst_sees_org_wide_data(
        self, client: AsyncClient, security_analyst_headers: dict, standard_user,
        security_analyst_user, db_session: AsyncSession,
    ):
        now = datetime.now(timezone.utc)
        await _seed_scan_with_findings(
            db_session, standard_user, risk_score=2.0, severities=[], open_ports=[], completed_at=now,
        )
        await _seed_scan_with_findings(
            db_session, security_analyst_user, risk_score=4.0, severities=[], open_ports=[], completed_at=now,
        )

        response = await client.get("/api/v1/dashboard/summary", headers=security_analyst_headers)
        assert response.status_code == 200
        # view_all_scans holder -- sees both, unfiltered, same as before this change.
        assert response.json()["total_scans"] == 2

    @pytest.mark.asyncio
    async def test_auditor_sees_org_wide_data_despite_read_only_role(
        self, client: AsyncClient, auditor_headers: dict, standard_user, db_session: AsyncSession,
    ):
        """Auditor has view_all_scans (it's a visibility permission, not a control one) --
        confirms the dashboard scoping check is keyed on the right permission."""
        now = datetime.now(timezone.utc)
        await _seed_scan_with_findings(
            db_session, standard_user, risk_score=3.0, severities=[], open_ports=[], completed_at=now,
        )

        response = await client.get("/api/v1/dashboard/summary", headers=auditor_headers)
        assert response.status_code == 200
        assert response.json()["total_scans"] == 1

    @pytest.mark.asyncio
    async def test_new_fields_also_scoped_to_own_scans(
        self, client: AsyncClient, standard_user_headers: dict, standard_user,
        security_analyst_user, db_session: AsyncSession,
    ):
        """average_scan_time_seconds and most_vulnerable_technology go through the
        same owner_id plumbing as every other field -- confirming they're not
        accidentally left unscoped the way the original 7 methods were."""
        now = datetime.now(timezone.utc)
        await _seed_scan_with_findings(
            db_session, security_analyst_user, risk_score=1.0, severities=["critical"], open_ports=[],
            created_at=now - timedelta(seconds=1000), completed_at=now,
            technologies=[{"name": "OtherPersonsTech", "version": None, "category": "cms"}],
        )
        await _seed_scan_with_findings(
            db_session, standard_user, risk_score=1.0, severities=["low"], open_ports=[],
            created_at=now - timedelta(seconds=10), completed_at=now,
            technologies=[{"name": "MyOwnTech", "version": None, "category": "cms"}],
        )

        response = await client.get("/api/v1/dashboard/summary", headers=standard_user_headers)
        assert response.status_code == 200
        body = response.json()
        assert body["average_scan_time_seconds"] == 10.0  # only the own scan's 10s duration
        assert body["most_vulnerable_technology"] == "MyOwnTech"  # never sees the other user's tech


class TestRiskTrendsScoping:
    @pytest.mark.asyncio
    async def test_standard_user_trend_excludes_others_scans(
        self, client: AsyncClient, standard_user_headers: dict, standard_user,
        security_analyst_user, db_session: AsyncSession,
    ):
        now = datetime.now(timezone.utc)
        await _seed_scan_with_findings(
            db_session, security_analyst_user, risk_score=10.0, severities=[], open_ports=[], completed_at=now,
        )
        await _seed_scan_with_findings(
            db_session, standard_user, risk_score=2.0, severities=[], open_ports=[], completed_at=now,
        )

        response = await client.get("/api/v1/dashboard/risk-trends?range=30d", headers=standard_user_headers)
        assert response.status_code == 200
        points = response.json()["points"]
        assert len(points) == 1
        assert points[0]["average_risk_score"] == 2.0  # not (10.0 + 2.0) / 2
