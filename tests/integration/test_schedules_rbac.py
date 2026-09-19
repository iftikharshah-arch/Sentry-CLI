"""
RBAC on `/schedules` cross-user visibility -- IAM_AND_RBAC.md §5's
"Resolved for the Scheduling domain" entry.

Same shape as tests/integration/test_assets_rbac.py: proves
`app/api/v1/schedules.py`'s `_can_view_all_schedules` swap (from a
hardcoded `role == Role.SUPER_ADMIN` to
`role_has_permission(user.role, Permission.VIEW_ALL_SCHEDULES)`)
actually grants the intended roles access, without loosening anything
for Standard User.
"""

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient

from tests.integration.test_scans import _create_target


async def _create_asset(client: AsyncClient, headers: dict, target_id: str) -> dict:
    response = await client.post("/api/v1/assets", json={"target_id": target_id}, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


async def _create_schedule(client: AsyncClient, headers: dict, asset_id: str) -> dict:
    run_at = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    response = await client.post(
        "/api/v1/schedules",
        json={"asset_id": asset_id, "recurrence_type": "once", "run_at": run_at},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return response.json()


async def _create_owned_schedule(client: AsyncClient, headers: dict, ip: str) -> dict:
    target_id = await _create_target(client, headers, value=ip)
    asset = await _create_asset(client, headers, target_id)
    return await _create_schedule(client, headers, asset["id"])


class TestScheduleCrossUserVisibility:
    @pytest.mark.asyncio
    async def test_auditor_cannot_create_or_control_schedules(
        self, client: AsyncClient, auditor_headers: dict, auth_headers: dict
    ):
        target_id = await _create_target(client, auditor_headers, value="9.9.9.20")
        asset = await _create_asset(client, auditor_headers, target_id)
        run_at = (datetime.now(UTC) + timedelta(days=1)).isoformat()
        create = await client.post(
            "/api/v1/schedules",
            json={"asset_id": asset["id"], "recurrence_type": "once", "run_at": run_at},
            headers=auditor_headers,
        )
        assert create.status_code == 403

        schedule = await _create_owned_schedule(client, auth_headers, "9.9.9.21")
        view = await client.get(f"/api/v1/schedules/{schedule['id']}", headers=auditor_headers)
        pause = await client.post(
            f"/api/v1/schedules/{schedule['id']}/pause", headers=auditor_headers
        )
        cancel = await client.delete(
            f"/api/v1/schedules/{schedule['id']}", headers=auditor_headers
        )
        assert view.status_code == 200
        assert pause.status_code == 404
        assert cancel.status_code == 404

    @pytest.mark.asyncio
    async def test_owner_can_view_their_own_schedule(self, client: AsyncClient, standard_user_headers: dict):
        schedule = await _create_owned_schedule(client, standard_user_headers, "9.9.9.1")

        response = await client.get(f"/api/v1/schedules/{schedule['id']}", headers=standard_user_headers)
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_standard_user_cannot_view_another_users_schedule(
        self, client: AsyncClient, standard_user_headers: dict, auth_headers: dict
    ):
        schedule = await _create_owned_schedule(client, auth_headers, "9.9.9.2")

        response = await client.get(f"/api/v1/schedules/{schedule['id']}", headers=standard_user_headers)
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_security_analyst_can_view_another_users_schedule(
        self, client: AsyncClient, security_analyst_headers: dict, auth_headers: dict
    ):
        schedule = await _create_owned_schedule(client, auth_headers, "9.9.9.3")

        response = await client.get(f"/api/v1/schedules/{schedule['id']}", headers=security_analyst_headers)
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_auditor_can_view_another_users_schedule(
        self, client: AsyncClient, auditor_headers: dict, auth_headers: dict
    ):
        schedule = await _create_owned_schedule(client, auth_headers, "9.9.9.4")

        response = await client.get(f"/api/v1/schedules/{schedule['id']}", headers=auditor_headers)
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_schedule_list_scoped_to_own_for_standard_user(
        self, client: AsyncClient, standard_user_headers: dict, auth_headers: dict
    ):
        await _create_owned_schedule(client, auth_headers, "9.9.9.5")
        own = await _create_owned_schedule(client, standard_user_headers, "9.9.9.6")

        response = await client.get("/api/v1/schedules", headers=standard_user_headers)
        assert response.status_code == 200
        ids = {item["id"] for item in response.json()["items"]}
        assert own["id"] in ids
        assert len(response.json()["items"]) == 1

    @pytest.mark.asyncio
    async def test_schedule_list_shows_everyone_for_auditor(
        self, client: AsyncClient, auditor_headers: dict, auth_headers: dict, standard_user_headers: dict
    ):
        admin_schedule = await _create_owned_schedule(client, auth_headers, "9.9.9.7")
        own_schedule = await _create_owned_schedule(client, standard_user_headers, "9.9.9.8")

        response = await client.get("/api/v1/schedules", headers=auditor_headers)
        assert response.status_code == 200
        ids = {item["id"] for item in response.json()["items"]}
        assert admin_schedule["id"] in ids
        assert own_schedule["id"] in ids
