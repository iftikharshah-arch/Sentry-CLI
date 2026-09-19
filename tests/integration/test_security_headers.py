"""
Integration tests for app/middleware/security_headers.py (BUG-018,
implemented directly per the release-hardening pass -- see that
module's docstring). Confirmed running against a real Postgres as
part of the full suite.
"""

import pytest
from httpx import AsyncClient


_ALWAYS_PRESENT = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
}


class TestSecurityHeaders:
    @pytest.mark.asyncio
    async def test_present_on_a_successful_response(self, client: AsyncClient):
        response = await client.get("/health")
        for header, value in _ALWAYS_PRESENT.items():
            assert response.headers.get(header) == value, f"{header} missing or wrong on 200 response"

    @pytest.mark.asyncio
    async def test_present_on_a_401_error_response(self, client: AsyncClient):
        """
        The subtler correctness case: security headers must not only
        appear on happy-path responses -- an unauthenticated/error
        response is exactly the kind of response most worth protecting.
        Also confirms middleware ordering is correct (this middleware
        must wrap the exception-handler layer, not sit inside it).
        """
        response = await client.get("/api/v1/dashboard/summary")
        assert response.status_code in (401, 403)
        for header, value in _ALWAYS_PRESENT.items():
            assert response.headers.get(header) == value, f"{header} missing or wrong on error response"

    @pytest.mark.asyncio
    async def test_present_on_a_404_error_response(self, client: AsyncClient):
        response = await client.get("/api/v1/this-route-does-not-exist")
        assert response.status_code == 404
        for header, value in _ALWAYS_PRESENT.items():
            assert response.headers.get(header) == value, f"{header} missing or wrong on 404 response"

    @pytest.mark.asyncio
    async def test_default_csp_is_locked_down_for_ordinary_api_routes(self, client: AsyncClient):
        response = await client.get("/health")
        csp = response.headers.get("content-security-policy")
        assert csp is not None
        assert "default-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp

    @pytest.mark.asyncio
    async def test_docs_endpoint_gets_relaxed_csp_not_the_strict_default(self, client: AsyncClient):
        """/docs is a real, working Swagger UI page that loads JS/CSS
        from a CDN -- the strict default-src 'none' would break it."""
        response = await client.get("/docs")
        assert response.status_code == 200
        csp = response.headers.get("content-security-policy")
        assert csp is not None
        assert "default-src 'none'" not in csp
        assert "cdn.jsdelivr.net" in csp

    @pytest.mark.asyncio
    async def test_redoc_endpoint_gets_relaxed_csp(self, client: AsyncClient):
        response = await client.get("/redoc")
        assert response.status_code == 200
        csp = response.headers.get("content-security-policy")
        assert csp is not None
        assert "default-src 'none'" not in csp
