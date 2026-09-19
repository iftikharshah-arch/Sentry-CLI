"""
RBAC on report routes (IAM_AND_RBAC.md section 2a / REPORT_SPECIFICATION.md
section 5) -- ownership/download_all_reports gate added to both
generate_report and get_report, neither of which had any access
control at all before this pass (any authenticated user could
generate or download any scan's report by ID).

Uses a directly-seeded scan (same technique as test_dashboard.py's
_seed_scan_with_findings) rather than a real end-to-end scan run --
the ownership check happens before the terminal-status/file-existence
checks in both routes, so it's independently testable without an
actual report ever being generated. The real generate/download
happy-path is already covered by test_reports.py.
"""

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession


async def _seed_scan(db_session: AsyncSession, owner, *, status: str = "COMPLETED") -> uuid.UUID:
    from app.models.scan import Scan
    from app.models.target import Target

    target = Target(value=f"target-{uuid.uuid4().hex[:8]}.example.com", target_type="domain", created_by=owner.id)
    db_session.add(target)
    await db_session.flush()

    scan = Scan(target_id=target.id, created_by=owner.id, status=status, progress_percentage=100)
    db_session.add(scan)
    await db_session.commit()
    return scan.id


class TestGenerateReportOwnership:
    @pytest.mark.asyncio
    async def test_owner_gets_past_ownership_check(
        self, client: AsyncClient, standard_user_headers: dict, standard_user, db_session: AsyncSession
    ):
        scan_id = await _seed_scan(db_session, standard_user)
        response = await client.post(f"/api/v1/reports/{scan_id}/generate?format=json", headers=standard_user_headers)
        # Owner passes the ownership gate; 202 since the scan is COMPLETED.
        assert response.status_code == 202

    @pytest.mark.asyncio
    async def test_non_owner_standard_user_gets_404(
        self, client: AsyncClient, standard_user_headers: dict, security_analyst_user, db_session: AsyncSession
    ):
        scan_id = await _seed_scan(db_session, security_analyst_user)
        response = await client.post(f"/api/v1/reports/{scan_id}/generate?format=json", headers=standard_user_headers)
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_security_analyst_can_generate_for_others_scan(
        self, client: AsyncClient, security_analyst_headers: dict, standard_user, db_session: AsyncSession
    ):
        scan_id = await _seed_scan(db_session, standard_user)
        response = await client.post(f"/api/v1/reports/{scan_id}/generate?format=json", headers=security_analyst_headers)
        assert response.status_code == 202

    @pytest.mark.asyncio
    async def test_auditor_can_generate_for_others_scan(
        self, client: AsyncClient, auditor_headers: dict, standard_user, db_session: AsyncSession
    ):
        """Auditor has download_all_reports even without control_any_scan -- a read-only
        role should still be able to pull reports on scans it didn't create."""
        scan_id = await _seed_scan(db_session, standard_user)
        response = await client.post(f"/api/v1/reports/{scan_id}/generate?format=json", headers=auditor_headers)
        assert response.status_code == 202


class TestGetReportOwnership:
    @pytest.mark.asyncio
    async def test_non_owner_standard_user_gets_404(
        self, client: AsyncClient, standard_user_headers: dict, security_analyst_user, db_session: AsyncSession
    ):
        scan_id = await _seed_scan(db_session, security_analyst_user)
        response = await client.get(f"/api/v1/reports/{scan_id}?format=json", headers=standard_user_headers)
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_owner_gets_past_ownership_check(
        self, client: AsyncClient, standard_user_headers: dict, standard_user, db_session: AsyncSession
    ):
        """
        No report has actually been generated for this scan, so this
        still 404s -- but the point of this test is that it 404s for
        "no report generated," not "not your scan." Distinguished via
        the error message, since both cases share the same status code.
        """
        scan_id = await _seed_scan(db_session, standard_user)
        response = await client.get(f"/api/v1/reports/{scan_id}?format=json", headers=standard_user_headers)
        assert response.status_code == 404
        assert "generated" in response.json()["message"].lower()  # "No json report has been generated..."
