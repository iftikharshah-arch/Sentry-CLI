"""
Integration tests for the Reports API (API_CONTRACTS.md section 6).

GAP FOUND during a coverage audit: no test file existed for this
feature at all despite it being fully implemented and shipped -- the
Report Engine handoff report claimed testing was "complete" for the
pieces it covered (data_assembler, json_renderer, recommendations,
risk_display) but never mentioned the API route layer itself had zero
coverage. Written now to close that gap. Same execution limitation as
every other integration test in this suite: needs FastAPI/SQLAlchemy/
Postgres, unavailable in this sandbox.
"""

import asyncio

import pytest
from httpx import AsyncClient


async def _create_target_and_scan(client: AsyncClient, auth_headers: dict) -> tuple[str, str]:
    target_response = await client.post(
        "/api/v1/targets", json={"value": "8.8.8.8", "target_type": "ip"}, headers=auth_headers
    )
    target_id = target_response.json()["id"]
    scan_response = await client.post("/api/v1/scans", json={"target_id": target_id}, headers=auth_headers)
    return target_id, scan_response.json()["id"]


async def _wait_for_terminal(client: AsyncClient, auth_headers: dict, scan_id: str) -> dict:
    detail = {}
    for _ in range(300):
        await asyncio.sleep(0.2)
        detail = (await client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers)).json()
        if detail.get("status") in ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "CANCELLED"):
            return detail
    raise AssertionError(f"Scan {scan_id} did not reach terminal status. Last seen: {detail}")


class TestGenerateReport:
    @pytest.mark.asyncio
    async def test_generate_returns_202_generating(self, client: AsyncClient, auth_headers: dict):
        _, scan_id = await _create_target_and_scan(client, auth_headers)
        await _wait_for_terminal(client, auth_headers, scan_id)

        response = await client.post(f"/api/v1/reports/{scan_id}/generate?format=json", headers=auth_headers)

        assert response.status_code == 202
        body = response.json()
        assert body["status"] == "generating"
        assert body["format"] == "json"

    @pytest.mark.asyncio
    async def test_generate_against_running_scan_returns_409(self, client: AsyncClient, auth_headers: dict):
        _, scan_id = await _create_target_and_scan(client, auth_headers)
        # Deliberately NOT waiting for terminal status -- scan is
        # likely still PENDING/RUNNING immediately after creation.
        response = await client.post(f"/api/v1/reports/{scan_id}/generate?format=json", headers=auth_headers)
        assert response.status_code == 409

    @pytest.mark.asyncio
    async def test_generate_unknown_scan_returns_404(self, client: AsyncClient, auth_headers: dict):
        response = await client.post(
            "/api/v1/reports/00000000-0000-0000-0000-000000000000/generate?format=json", headers=auth_headers
        )
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_generate_invalid_format_returns_422(self, client: AsyncClient, auth_headers: dict):
        _, scan_id = await _create_target_and_scan(client, auth_headers)
        response = await client.post(f"/api/v1/reports/{scan_id}/generate?format=xml", headers=auth_headers)
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_requires_authentication(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/reports/00000000-0000-0000-0000-000000000000/generate?format=json"
        )
        assert response.status_code in (401, 403)


class TestGetReport:
    @pytest.mark.asyncio
    async def test_get_unknown_scan_returns_404(self, client: AsyncClient, auth_headers: dict):
        response = await client.get(
            "/api/v1/reports/00000000-0000-0000-0000-000000000000?format=json", headers=auth_headers
        )
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_get_json_after_eager_generation(self, client: AsyncClient, auth_headers: dict):
        """
        SCAN_MANAGER.md section 3 step 10: reports are generated
        EAGERLY on scan completion, not only on explicit request -- so
        a JSON report should already exist shortly after the scan
        reaches a terminal state, without ever calling POST .../generate.
        """
        _, scan_id = await _create_target_and_scan(client, auth_headers)
        await _wait_for_terminal(client, auth_headers, scan_id)

        # Give the eager background generation task a moment.
        report_body = None
        for _ in range(30):
            await asyncio.sleep(0.1)
            response = await client.get(f"/api/v1/reports/{scan_id}?format=json", headers=auth_headers)
            if response.status_code == 200:
                report_body = response.json()
                break

        assert report_body is not None, "Eager report generation did not produce a JSON report in time."
        assert report_body["scan"]["id"] == scan_id
        assert "risk" in report_body
        assert "disclosure" in report_body

    @pytest.mark.asyncio
    async def test_get_pdf_after_eager_generation(self, client: AsyncClient, auth_headers: dict):
        """
        KI-004: PDF generation was completely broken until the
        pydyf<0.11.0 pin fix (Kozea/WeasyPrint#2620) -- and had zero
        automated coverage even after that fix, so nothing would catch
        a regression if the pin were removed/bumped or a similar
        upstream break recurred. Mirrors test_get_json_after_eager_
        generation above, but for the format that actually has a
        history of silently breaking.
        """
        _, scan_id = await _create_target_and_scan(client, auth_headers)
        await _wait_for_terminal(client, auth_headers, scan_id)

        response = None
        for _ in range(30):
            await asyncio.sleep(0.1)
            response = await client.get(f"/api/v1/reports/{scan_id}?format=pdf", headers=auth_headers)
            if response.status_code == 200:
                break

        assert response is not None and response.status_code == 200, (
            "Eager report generation did not produce a PDF report in time."
        )
        assert response.headers["content-type"] == "application/pdf"
        assert response.content.startswith(b"%PDF-"), "response body is not a real PDF (missing %PDF- magic bytes)"
        assert len(response.content) > 1000, "PDF is suspiciously small to contain a real rendered report"

    @pytest.mark.asyncio
    async def test_requires_authentication(self, client: AsyncClient):
        response = await client.get("/api/v1/reports/00000000-0000-0000-0000-000000000000?format=json")
        assert response.status_code in (401, 403)
