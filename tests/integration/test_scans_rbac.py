"""
RBAC on scan-lifecycle endpoints -- IAM_AND_RBAC.md section 2a.

Covers the same 8 scenarios manually verified against real Permission/
role_has_permission/can_control_owned_resource logic before this
landed (see backend/docs/ owner handoff docs for that history), now as
real pytest-collectible integration tests: owner access, non-owner
Standard User (404 view / 403 control), Security Analyst (full access
to others' scans), Auditor (view-only -- confirms the read-only design
intent actually holds, not just documented), and Super Admin.

NOTE ON RUNNABILITY: like every other test in this suite per
CURRENT_STATE.md, this requires a real Postgres test database and the
full dependency set installed -- neither available in the sandbox this
was written in. More specifically, these tests ALSO require
`app/models/user.py` to have the `is_active`/`must_change_password`
columns mapped (added by migrations 0005/0006) -- without that,
`get_current_user`'s dependency chain raises AttributeError on every
request here, not just these new ones. See
backend/docs/CLAUDE4_RBAC_SCAN_CONTROL_INTEGRATION.md for the exact
status of that dependency.
"""

import pytest
from httpx import AsyncClient

from tests.integration.test_scans import _create_target


async def _create_scan(client: AsyncClient, headers: dict, target_id: str) -> dict:
    response = await client.post("/api/v1/scans", json={"target_id": target_id}, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


class TestCreateScanPermission:
    @pytest.mark.asyncio
    async def test_standard_user_cannot_scan_another_users_target(
        self, client: AsyncClient, standard_user_headers: dict, auth_headers: dict
    ):
        target_id = await _create_target(client, auth_headers, value="8.8.4.20")
        response = await client.post(
            "/api/v1/scans", json={"target_id": target_id}, headers=standard_user_headers
        )
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_standard_user_can_create_scan(self, client: AsyncClient, standard_user_headers: dict):
        target_id = await _create_target(client, standard_user_headers)
        response = await client.post("/api/v1/scans", json={"target_id": target_id}, headers=standard_user_headers)
        assert response.status_code == 201

    @pytest.mark.asyncio
    async def test_auditor_cannot_create_scan(self, client: AsyncClient, auditor_headers: dict, auth_headers: dict):
        # Auditor has view_all_scans but not run_scans -- needs a target
        # that exists, so create it as admin first (auditor creating
        # targets is a separate permission this test isn't about).
        target_id = await _create_target(client, auth_headers)
        response = await client.post("/api/v1/scans", json={"target_id": target_id}, headers=auditor_headers)
        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_security_analyst_can_create_scan(self, client: AsyncClient, security_analyst_headers: dict):
        target_id = await _create_target(client, security_analyst_headers)
        response = await client.post("/api/v1/scans", json={"target_id": target_id}, headers=security_analyst_headers)
        assert response.status_code == 201


class TestScanVisibility:
    @pytest.mark.asyncio
    async def test_owner_can_view_own_scan(self, client: AsyncClient, standard_user_headers: dict):
        target_id = await _create_target(client, standard_user_headers)
        scan = await _create_scan(client, standard_user_headers, target_id)

        response = await client.get(f"/api/v1/scans/{scan['id']}", headers=standard_user_headers)
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_non_owner_standard_user_gets_404(
        self, client: AsyncClient, standard_user_headers: dict, security_analyst_headers: dict
    ):
        # security_analyst creates it (any authenticated run_scans holder
        # can), standard_user (unrelated, non-owner) tries to view it.
        target_id = await _create_target(client, security_analyst_headers)
        scan = await _create_scan(client, security_analyst_headers, target_id)

        response = await client.get(f"/api/v1/scans/{scan['id']}", headers=standard_user_headers)
        assert response.status_code == 404

        findings_response = await client.get(f"/api/v1/scans/{scan['id']}/findings", headers=standard_user_headers)
        assert findings_response.status_code == 404

    @pytest.mark.asyncio
    async def test_security_analyst_can_view_others_scan(
        self, client: AsyncClient, standard_user_headers: dict, security_analyst_headers: dict
    ):
        target_id = await _create_target(client, standard_user_headers)
        scan = await _create_scan(client, standard_user_headers, target_id)

        response = await client.get(f"/api/v1/scans/{scan['id']}", headers=security_analyst_headers)
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_auditor_can_view_others_scan(
        self, client: AsyncClient, standard_user_headers: dict, auditor_headers: dict
    ):
        target_id = await _create_target(client, standard_user_headers)
        scan = await _create_scan(client, standard_user_headers, target_id)

        response = await client.get(f"/api/v1/scans/{scan['id']}", headers=auditor_headers)
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_list_scans_filters_to_own_for_standard_user(
        self, client: AsyncClient, standard_user_headers: dict, security_analyst_headers: dict
    ):
        # security_analyst creates a scan standard_user did not create.
        other_target = await _create_target(client, security_analyst_headers, value="1.1.1.1")
        await _create_scan(client, security_analyst_headers, other_target)

        own_target = await _create_target(client, standard_user_headers, value="8.8.4.4")
        own_scan = await _create_scan(client, standard_user_headers, own_target)

        response = await client.get("/api/v1/scans", headers=standard_user_headers)
        assert response.status_code == 200
        ids = {item["id"] for item in response.json()["items"]}
        assert own_scan["id"] in ids
        assert len(ids) == 1  # never sees security_analyst's scan

    @pytest.mark.asyncio
    async def test_list_scans_unfiltered_for_auditor(
        self, client: AsyncClient, standard_user_headers: dict, auditor_headers: dict
    ):
        target_id = await _create_target(client, standard_user_headers)
        scan = await _create_scan(client, standard_user_headers, target_id)

        response = await client.get("/api/v1/scans", headers=auditor_headers)
        assert response.status_code == 200
        ids = {item["id"] for item in response.json()["items"]}
        assert scan["id"] in ids  # auditor sees it despite not owning it


class TestScanControl:
    @pytest.mark.asyncio
    async def test_owner_can_cancel_own_scan(self, client: AsyncClient, standard_user_headers: dict):
        target_id = await _create_target(client, standard_user_headers)
        scan = await _create_scan(client, standard_user_headers, target_id)

        response = await client.post(f"/api/v1/scans/{scan['id']}/cancel", headers=standard_user_headers)
        assert response.status_code == 202

    @pytest.mark.asyncio
    async def test_non_owner_standard_user_gets_403_on_cancel(
        self, client: AsyncClient, standard_user_headers: dict, security_analyst_headers: dict
    ):
        target_id = await _create_target(client, security_analyst_headers)
        scan = await _create_scan(client, security_analyst_headers, target_id)

        response = await client.post(f"/api/v1/scans/{scan['id']}/cancel", headers=standard_user_headers)
        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_auditor_gets_403_on_cancel_despite_view_access(
        self, client: AsyncClient, standard_user_headers: dict, auditor_headers: dict
    ):
        """
        The specific scenario IAM_AND_RBAC.md's design intent depends on:
        Auditor can SEE this scan (view_all_scans) but must NOT be able
        to act on it (no control_any_scan). If this were ever a single
        combined permission, this test would catch it turning into 202.
        """
        target_id = await _create_target(client, standard_user_headers)
        scan = await _create_scan(client, standard_user_headers, target_id)

        view_response = await client.get(f"/api/v1/scans/{scan['id']}", headers=auditor_headers)
        assert view_response.status_code == 200

        cancel_response = await client.post(f"/api/v1/scans/{scan['id']}/cancel", headers=auditor_headers)
        assert cancel_response.status_code == 403

    @pytest.mark.asyncio
    async def test_security_analyst_can_cancel_others_scan(
        self, client: AsyncClient, standard_user_headers: dict, security_analyst_headers: dict
    ):
        target_id = await _create_target(client, standard_user_headers)
        scan = await _create_scan(client, standard_user_headers, target_id)

        response = await client.post(f"/api/v1/scans/{scan['id']}/cancel", headers=security_analyst_headers)
        assert response.status_code == 202

    @pytest.mark.asyncio
    async def test_super_admin_can_cancel_any_scan(
        self, client: AsyncClient, standard_user_headers: dict, auth_headers: dict
    ):
        # auth_headers == admin_user == super_admin (see conftest.py).
        target_id = await _create_target(client, standard_user_headers)
        scan = await _create_scan(client, standard_user_headers, target_id)

        response = await client.post(f"/api/v1/scans/{scan['id']}/cancel", headers=auth_headers)
        assert response.status_code == 202
