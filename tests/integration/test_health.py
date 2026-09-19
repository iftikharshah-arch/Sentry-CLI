import pytest
from httpx import AsyncClient


class TestHealthEndpoint:
    @pytest.mark.asyncio
    async def test_health_check_returns_ok(self, client: AsyncClient):
        response = await client.get("/health")

        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert "environment" in body


class TestGlobalErrorHandling:
    @pytest.mark.asyncio
    async def test_unknown_route_returns_consistent_error_envelope(self, client: AsyncClient):
        response = await client.get("/this-route-does-not-exist")

        assert response.status_code == 404
        body = response.json()
        assert "error" in body
        assert "code" in body["error"]
        assert "message" in body["error"]

    @pytest.mark.asyncio
    async def test_response_includes_request_id_header(self, client: AsyncClient):
        response = await client.get("/health")
        assert "x-request-id" in {k.lower() for k in response.headers.keys()}
