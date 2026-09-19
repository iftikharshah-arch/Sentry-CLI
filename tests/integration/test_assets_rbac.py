"""
RBAC on `/assets` cross-user visibility -- IAM_AND_RBAC.md §5's
"Resolved for the Asset Management domain" entry.

Covers exactly what changed: `app/api/v1/assets.py`'s
`_can_view_all_assets` used to hardcode `role == Role.SUPER_ADMIN`;
it now calls `role_has_permission(user.role, Permission.VIEW_ALL_ASSETS)`.
This test suite exists to prove that swap actually grants the intended
roles (Security Analyst, Auditor) access it didn't have before, without
loosening anything for Standard User, and without needing any of
Claude B's own asset-feature tests (tags/groups/notes/favorites) to
also exist for this specific behavior to be verifiable.
"""

import pytest
from httpx import AsyncClient

from tests.integration.test_scans import _create_target


async def _create_asset(client: AsyncClient, headers: dict, target_id: str) -> dict:
    response = await client.post("/api/v1/assets", json={"target_id": target_id}, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


class TestAssetCrossUserVisibility:
    @pytest.mark.asyncio
    async def test_auditor_can_view_but_cannot_modify_or_delete_another_users_asset(
        self, client: AsyncClient, auditor_headers: dict, auth_headers: dict
    ):
        target_id = await _create_target(client, auth_headers, value="1.1.1.30")
        asset = await _create_asset(client, auth_headers, target_id)

        view = await client.get(f"/api/v1/assets/{asset['id']}", headers=auditor_headers)
        update = await client.patch(
            f"/api/v1/assets/{asset['id']}", json={"name": "unauthorized"},
            headers=auditor_headers,
        )
        delete = await client.delete(f"/api/v1/assets/{asset['id']}", headers=auditor_headers)

        assert view.status_code == 200
        assert update.status_code == 404
        assert delete.status_code == 404

    @pytest.mark.asyncio
    async def test_recreating_owned_asset_is_idempotent_and_restores_it(
        self, client: AsyncClient, standard_user_headers: dict
    ):
        target_id = await _create_target(client, standard_user_headers, value="1.1.1.20")
        original = await _create_asset(client, standard_user_headers, target_id)
        archived = await client.post(
            f"/api/v1/assets/{original['id']}/archive", headers=standard_user_headers
        )
        assert archived.status_code == 200

        recreated = await client.post(
            "/api/v1/assets",
            json={"target_id": target_id, "name": "Reusable asset"},
            headers=standard_user_headers,
        )

        assert recreated.status_code == 201, recreated.text
        assert recreated.json()["id"] == original["id"]
        assert recreated.json()["name"] == "Reusable asset"
        assert recreated.json()["is_archived"] is False

    @pytest.mark.asyncio
    async def test_owner_can_view_their_own_asset(self, client: AsyncClient, standard_user_headers: dict):
        target_id = await _create_target(client, standard_user_headers, value="1.1.1.1")
        asset = await _create_asset(client, standard_user_headers, target_id)

        response = await client.get(f"/api/v1/assets/{asset['id']}", headers=standard_user_headers)
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_standard_user_cannot_view_another_users_asset(
        self, client: AsyncClient, standard_user_headers: dict, auth_headers: dict
    ):
        # Admin creates their own asset; the Standard User (no
        # VIEW_ALL_ASSETS) tries to view it directly by id.
        target_id = await _create_target(client, auth_headers, value="1.1.1.2")
        asset = await _create_asset(client, auth_headers, target_id)

        response = await client.get(f"/api/v1/assets/{asset['id']}", headers=standard_user_headers)
        # 404, not 403 -- don't reveal that an asset exists to a non-owner without the permission.
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_security_analyst_can_view_another_users_asset(
        self, client: AsyncClient, security_analyst_headers: dict, auth_headers: dict
    ):
        target_id = await _create_target(client, auth_headers, value="1.1.1.3")
        asset = await _create_asset(client, auth_headers, target_id)

        response = await client.get(f"/api/v1/assets/{asset['id']}", headers=security_analyst_headers)
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_auditor_can_view_another_users_asset(
        self, client: AsyncClient, auditor_headers: dict, auth_headers: dict
    ):
        target_id = await _create_target(client, auth_headers, value="1.1.1.4")
        asset = await _create_asset(client, auth_headers, target_id)

        response = await client.get(f"/api/v1/assets/{asset['id']}", headers=auditor_headers)
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_asset_list_scoped_to_own_for_standard_user(
        self, client: AsyncClient, standard_user_headers: dict, auth_headers: dict
    ):
        # Admin's asset should not appear in a Standard User's own asset list.
        admin_target_id = await _create_target(client, auth_headers, value="1.1.1.5")
        await _create_asset(client, auth_headers, admin_target_id)

        own_target_id = await _create_target(client, standard_user_headers, value="1.1.1.6")
        own_asset = await _create_asset(client, standard_user_headers, own_target_id)

        response = await client.get("/api/v1/assets", headers=standard_user_headers)
        assert response.status_code == 200
        ids = {item["id"] for item in response.json()["items"]}
        assert own_asset["id"] in ids
        assert len(response.json()["items"]) == 1

    @pytest.mark.asyncio
    async def test_asset_list_shows_everyone_for_auditor(
        self, client: AsyncClient, auditor_headers: dict, auth_headers: dict, standard_user_headers: dict
    ):
        admin_target_id = await _create_target(client, auth_headers, value="1.1.1.7")
        admin_asset = await _create_asset(client, auth_headers, admin_target_id)

        own_target_id = await _create_target(client, standard_user_headers, value="1.1.1.8")
        own_asset = await _create_asset(client, standard_user_headers, own_target_id)

        response = await client.get("/api/v1/assets", headers=auditor_headers)
        assert response.status_code == 200
        ids = {item["id"] for item in response.json()["items"]}
        assert admin_asset["id"] in ids
        assert own_asset["id"] in ids
