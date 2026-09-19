import asyncio

import pytest
from httpx import AsyncClient


async def _create_target(client: AsyncClient, auth_headers: dict, value: str = "8.8.8.8") -> str:
    response = await client.post(
        "/api/v1/targets", json={"value": value, "target_type": "ip"}, headers=auth_headers
    )
    return response.json()["id"]


class TestCreateScan:
    @pytest.mark.asyncio
    async def test_create_scan_returns_pending(self, client: AsyncClient, auth_headers: dict):
        target_id = await _create_target(client, auth_headers)

        response = await client.post(
            "/api/v1/scans", json={"target_id": target_id, "name": "Production baseline"}, headers=auth_headers
        )

        assert response.status_code == 201
        body = response.json()
        assert body["status"] == "PENDING"
        assert body["progress_percentage"] == 0
        assert body["name"] == "Production baseline"
        assert body["target_value"] == "8.8.8.8"

    @pytest.mark.asyncio
    async def test_create_scan_unknown_target_returns_404(self, client: AsyncClient, auth_headers: dict):
        response = await client.post(
            "/api/v1/scans",
            json={"target_id": "00000000-0000-0000-0000-000000000000"},
            headers=auth_headers,
        )
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_create_scan_requires_authentication(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/scans", json={"target_id": "00000000-0000-0000-0000-000000000000"}
        )
        assert response.status_code in (401, 403)


class TestScanOrchestrationHonesty:
    """
    CORRECTED (Claude C flagged the need to verify this for real, not
    just trust the docstring): an earlier version of this test assumed
    app/scanners/registry.py's REGISTRY was empty and asserted every
    scan reaches COMPLETED_WITH_ERRORS. That assumption stopped being
    true once all 12 scanners were implemented and registered -- and
    nobody caught it until now. Worse: every scanner's own
    unreachable-target handling is coded as ModuleStatus.SUCCESS with
    empty/informational data (none of them self-report FAILURE), so
    against a real target a normal scan now reaches plain COMPLETED,
    not COMPLETED_WITH_ERRORS. The two tests below reflect that
    corrected understanding and actually exercise both status outcomes
    instead of assuming one.
    """

    @pytest.mark.asyncio
    async def test_scan_against_ip_target_with_all_scanners_registered_completes(
        self, client: AsyncClient, auth_headers: dict
    ):
        """
        Happy-path status check. 8.8.8.8 has no HTTP service, but every
        scanner is written to treat "no service reachable" as a
        successful, empty result -- not a failure -- so the scan-level
        status should be plain COMPLETED, not COMPLETED_WITH_ERRORS.
        """
        target_id = await _create_target(client, auth_headers)
        create_response = await client.post(
            "/api/v1/scans", json={"target_id": target_id}, headers=auth_headers
        )
        scan_id = create_response.json()["id"]

        detail = await _wait_for_terminal_status(client, auth_headers, scan_id)

        assert detail["status"] == "COMPLETED"
        assert len(detail["modules"]) == 16  # 13 original + 3 Claude 5 / Vulnerability Research additions
        # This target genuinely produces findings against a real
        # scan (e.g. TLS cert validation), so the Risk Engine should
        # have computed a real score, not left it NULL.
        assert detail["overall_risk_score"] is not None
        assert 0.0 <= detail["overall_risk_score"] <= 10.0

    @pytest.mark.asyncio
    async def test_a_genuinely_failing_module_produces_completed_with_errors(
        self, client: AsyncClient, auth_headers: dict, monkeypatch
    ):
        """
        Directly answers Claude C's flagged concern: confirm
        COMPLETED_WITH_ERRORS is actually reachable by real orchestration
        logic, not merely documented in a docstring/schema CHECK
        constraint that never gets exercised. Injects one scanner that
        raises, leaves the other 15 as the real registered
        implementations, and checks the scan-level status reflects the
        partial failure correctly.
        """
        import app.engine.scanners.registry as registry_module

        class _AlwaysFailsScanner:
            name = "dns_scanner"

            async def run(self, context):
                raise RuntimeError("Injected failure for COMPLETED_WITH_ERRORS test coverage.")

        monkeypatch.setitem(registry_module.REGISTRY, "dns_scanner", _AlwaysFailsScanner())

        target_id = await _create_target(client, auth_headers)
        create_response = await client.post(
            "/api/v1/scans", json={"target_id": target_id}, headers=auth_headers
        )
        scan_id = create_response.json()["id"]

        detail = await _wait_for_terminal_status(client, auth_headers, scan_id)

        assert detail["status"] == "COMPLETED_WITH_ERRORS"
        dns_module = next(m for m in detail["modules"] if m["module_name"] == "dns_scanner")
        assert dns_module["status"] == "FAILED"
        assert "Injected failure" in (dns_module["error_message"] or "")
        # The other 12 modules should still have run normally despite
        # one module's failure -- SCAN_MANAGER.md section 8: "a module
        # must never crash the whole scan process."
        other_modules = [m for m in detail["modules"] if m["module_name"] != "dns_scanner"]
        assert len(other_modules) == 12
        assert all(m["status"] == "COMPLETED" for m in other_modules)


async def _wait_for_terminal_status(client: AsyncClient, auth_headers: dict, scan_id: str, timeout_iterations: int = 300) -> dict:
    detail = {}
    for _ in range(timeout_iterations):
        await asyncio.sleep(0.2)
        detail = (await client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers)).json()
        if detail.get("status") in ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "CANCELLED"):
            return detail
    raise AssertionError(f"Scan {scan_id} did not reach a terminal status within the wait window. Last seen: {detail}")


class TestCancelScan:
    @pytest.mark.asyncio
    async def test_cancel_unknown_scan_returns_404(self, client: AsyncClient, auth_headers: dict):
        response = await client.post(
            "/api/v1/scans/00000000-0000-0000-0000-000000000000/cancel", headers=auth_headers
        )
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_cancel_mid_flight_stops_scan_before_all_modules_run(
        self, client: AsyncClient, auth_headers: dict
    ):
        """
        Real, end-to-end verification that cancellation actually stops
        a running scan -- previously only the 404-unknown-scan case was
        tested, never the actual CANCELLED-mid-scan orchestration path.
        Cancellation is checked between modules only (not mid-module),
        so cancelling almost immediately after creation should still
        leave some of the 16 modules never having run.
        """
        target_id = await _create_target(client, auth_headers)
        scan_response = await client.post("/api/v1/scans", json={"target_id": target_id}, headers=auth_headers)
        scan_id = scan_response.json()["id"]

        await asyncio.sleep(0.3)  # let orchestration begin, then cancel almost immediately
        cancel_response = await client.post(f"/api/v1/scans/{scan_id}/cancel", headers=auth_headers)
        assert cancel_response.status_code == 202
        assert cancel_response.json()["cancellation_requested"] is True

        detail = await _wait_for_terminal_status(client, auth_headers, scan_id)

        assert detail["status"] == "CANCELLED"
        # ScanModule rows are only created as each module starts (not
        # pre-created for the whole pipeline), so cancelling early means
        # fewer than all 16 modules should have a row at all.
        assert len(detail["modules"]) < 16, "expected cancellation to stop the scan before every module ran"

    @pytest.mark.asyncio
    async def test_cancel_already_terminal_scan_returns_409(
        self, client: AsyncClient, auth_headers: dict
    ):
        target_id = await _create_target(client, auth_headers)
        scan_response = await client.post("/api/v1/scans", json={"target_id": target_id}, headers=auth_headers)
        scan_id = scan_response.json()["id"]
        await _wait_for_terminal_status(client, auth_headers, scan_id)

        response = await client.post(f"/api/v1/scans/{scan_id}/cancel", headers=auth_headers)
        assert response.status_code == 409


class TestWSTicketEndpoint:
    @pytest.mark.asyncio
    async def test_issues_ticket_for_existing_scan(self, client: AsyncClient, auth_headers: dict):
        target_id = await _create_target(client, auth_headers)
        create_response = await client.post("/api/v1/scans", json={"target_id": target_id}, headers=auth_headers)
        scan_id = create_response.json()["id"]

        # ADR-0016 / API_CONTRACTS.md v1.0.3: POST, 201, opaque ticket, 30s TTL.
        response = await client.post(f"/api/v1/scans/{scan_id}/ws-ticket", headers=auth_headers)
        assert response.status_code == 201
        body = response.json()
        assert "ticket" in body
        assert body["expires_in"] == 30

    @pytest.mark.asyncio
    async def test_each_request_issues_a_distinct_ticket(self, client: AsyncClient, auth_headers: dict):
        """Opaque per-issue tickets, not a deterministic/reusable value."""
        target_id = await _create_target(client, auth_headers)
        create_response = await client.post("/api/v1/scans", json={"target_id": target_id}, headers=auth_headers)
        scan_id = create_response.json()["id"]

        first = await client.post(f"/api/v1/scans/{scan_id}/ws-ticket", headers=auth_headers)
        second = await client.post(f"/api/v1/scans/{scan_id}/ws-ticket", headers=auth_headers)

        assert first.json()["ticket"] != second.json()["ticket"]

    @pytest.mark.asyncio
    async def test_unknown_scan_returns_404(self, client: AsyncClient, auth_headers: dict):
        response = await client.post(
            "/api/v1/scans/00000000-0000-0000-0000-000000000000/ws-ticket", headers=auth_headers
        )
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_requires_authentication(self, client: AsyncClient):
        response = await client.post("/api/v1/scans/00000000-0000-0000-0000-000000000000/ws-ticket")
        assert response.status_code in (401, 403)


class TestListScans:
    @pytest.mark.asyncio
    async def test_list_returns_paginated_envelope(self, client: AsyncClient, auth_headers: dict):
        target_id = await _create_target(client, auth_headers)
        await client.post("/api/v1/scans", json={"target_id": target_id}, headers=auth_headers)

        response = await client.get("/api/v1/scans", headers=auth_headers)
        assert response.status_code == 200
        body = response.json()
        assert "items" in body

    @pytest.mark.asyncio
    async def test_unsupported_sort_field_returns_422(self, client: AsyncClient, auth_headers: dict):
        response = await client.get("/api/v1/scans?sort=-nonexistent_field", headers=auth_headers)
        assert response.status_code == 422
