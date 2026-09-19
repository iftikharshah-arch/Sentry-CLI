import pytest
from httpx import AsyncClient


class TestCreateTarget:
    @pytest.mark.asyncio
    async def test_create_valid_domain_target(self, client: AsyncClient, auth_headers: dict, monkeypatch):
        import app.engine.security.target_validation as tv

        monkeypatch.setattr(tv, "_resolve_domain_blocking", lambda domain: "93.184.216.34")

        response = await client.post(
            "/api/v1/targets", json={"value": "example.com", "target_type": "domain"}, headers=auth_headers
        )
        assert response.status_code == 201
        body = response.json()
        assert body["value"] == "example.com"
        assert body["target_type"] == "domain"

    @pytest.mark.asyncio
    async def test_create_valid_ip_target(self, client: AsyncClient, auth_headers: dict):
        response = await client.post(
            "/api/v1/targets", json={"value": "8.8.8.8", "target_type": "ip"}, headers=auth_headers
        )
        assert response.status_code == 201

    @pytest.mark.asyncio
    async def test_rejects_private_ip_target(self, client: AsyncClient, auth_headers: dict):
        response = await client.post(
            "/api/v1/targets", json={"value": "127.0.0.1", "target_type": "ip"}, headers=auth_headers
        )
        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_rejects_cloud_metadata_target(self, client: AsyncClient, auth_headers: dict):
        response = await client.post(
            "/api/v1/targets", json={"value": "169.254.169.254", "target_type": "ip"}, headers=auth_headers
        )
        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_resubmitting_same_target_reuses_row(self, client: AsyncClient, auth_headers: dict):
        first = await client.post(
            "/api/v1/targets", json={"value": "8.8.4.4", "target_type": "ip"}, headers=auth_headers
        )
        second = await client.post(
            "/api/v1/targets", json={"value": "8.8.4.4", "target_type": "ip"}, headers=auth_headers
        )
        assert first.json()["id"] == second.json()["id"]

    @pytest.mark.asyncio
    async def test_requires_authentication(self, client: AsyncClient):
        response = await client.post("/api/v1/targets", json={"value": "8.8.8.8", "target_type": "ip"})
        assert response.status_code in (401, 403)


class TestListTargets:
    @pytest.mark.asyncio
    async def test_list_returns_paginated_envelope(self, client: AsyncClient, auth_headers: dict):
        await client.post("/api/v1/targets", json={"value": "1.1.1.1", "target_type": "ip"}, headers=auth_headers)

        response = await client.get("/api/v1/targets", headers=auth_headers)
        assert response.status_code == 200
        body = response.json()
        assert "items" in body and "page" in body and "total_items" in body


class TestGetTarget:
    @pytest.mark.asyncio
    async def test_standard_users_have_isolated_target_rows(
        self, client: AsyncClient, standard_user_headers: dict, auth_headers: dict
    ):
        admin = await client.post(
            "/api/v1/targets", json={"value": "8.8.4.4", "target_type": "ip"},
            headers=auth_headers,
        )
        own = await client.post(
            "/api/v1/targets", json={"value": "8.8.4.4", "target_type": "ip"},
            headers=standard_user_headers,
        )

        assert admin.status_code == 201
        assert own.status_code == 201
        assert own.json()["id"] != admin.json()["id"]
        hidden = await client.get(
            f"/api/v1/targets/{admin.json()['id']}", headers=standard_user_headers
        )
        assert hidden.status_code == 404

    @pytest.mark.asyncio
    async def test_get_unknown_target_returns_404(self, client: AsyncClient, auth_headers: dict):
        response = await client.get(
            "/api/v1/targets/00000000-0000-0000-0000-000000000000", headers=auth_headers
        )
        assert response.status_code == 404
