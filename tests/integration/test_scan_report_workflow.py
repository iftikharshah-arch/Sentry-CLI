"""Deterministic release-gate workflow from scan visibility to PDF download."""

import pytest
from datetime import datetime, timezone
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.integration.test_dashboard import _seed_scan_with_findings


@pytest.mark.asyncio
async def test_scan_history_dashboard_and_pdf_share_complete_contract(
    client: AsyncClient,
    auth_headers: dict,
    db_session: AsyncSession,
    admin_user,
):
    scan_id = await _seed_scan_with_findings(
        db_session,
        admin_user,
        risk_score=7.4,
        severities=["high", "medium"],
        open_ports=[80, 443],
        completed_at=datetime.now(timezone.utc),
    )

    history_response = await client.get("/api/v1/scans?sort=-created_at", headers=auth_headers)
    assert history_response.status_code == 200
    history_scan = next(item for item in history_response.json()["items"] if item["id"] == str(scan_id))
    assert history_scan["target_value"].endswith(".example.com")
    assert history_scan["target_id"]

    dashboard_response = await client.get("/api/v1/dashboard/summary", headers=auth_headers)
    assert dashboard_response.status_code == 200
    dashboard_scan = next(item for item in dashboard_response.json()["recent_scans"] if item["id"] == str(scan_id))
    # The same summary schema must mean the same thing on both routes.
    for field in ("id", "target_id", "target_value", "status", "progress_percentage", "created_at"):
        assert dashboard_scan[field] == history_scan[field]

    generate_response = await client.post(
        f"/api/v1/reports/{scan_id}/generate?format=pdf", headers=auth_headers
    )
    assert generate_response.status_code == 202
    assert generate_response.json()["status"] == "ready"
    assert generate_response.json()["job_id"]

    job_response = await client.get(
        f"/api/v1/reports/jobs/{scan_id}?format=pdf", headers=auth_headers
    )
    assert job_response.status_code == 200
    assert job_response.json()["status"] == "ready"
    assert job_response.json()["attempts"] == 1

    download_response = await client.get(
        f"/api/v1/reports/{scan_id}?format=pdf", headers=auth_headers
    )
    assert download_response.status_code == 200
    assert download_response.headers["content-type"] == "application/pdf"
    assert download_response.content.startswith(b"%PDF-")
    assert len(download_response.content) > 1000
