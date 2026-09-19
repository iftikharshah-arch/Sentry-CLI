import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.security_header_scanner import SecurityHeaderScanner


_FULL_HEADERS = {
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "strict-transport-security": "max-age=31536000",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=()",
}


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


def _configure(monkeypatch, handler):
    import app.engine.scanners.security_header_scanner as mod

    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


class TestSecurityHeaderScanner:
    @pytest.mark.asyncio
    async def test_missing_xfo_is_not_duplicated_with_clickjacking_observation(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={}, text="<html></html>")

        _configure(monkeypatch, handler)
        result = await SecurityHeaderScanner().run(_context())

        assert "x-frame-options" not in result.raw_data["missing_headers"]
        assert sum(f.category == "clickjacking_protection_missing" for f in result.findings) == 1
        assert not any(f.title == "Missing X-Frame-Options header" for f in result.findings)
        assert len(result.findings) == 6  # five header observations + one framing observation

    @pytest.mark.asyncio
    async def test_missing_headers_use_best_practice_category(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="<html></html>")

        _configure(monkeypatch, handler)
        result = await SecurityHeaderScanner().run(_context())
        header_findings = [f for f in result.findings if f.category == "security_header_best_practice"]

        assert len(header_findings) == 5
        assert all("not proof" in f.description for f in header_findings)

    @pytest.mark.asyncio
    async def test_no_findings_with_complete_controls(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers=dict(_FULL_HEADERS), text="<html></html>")

        _configure(monkeypatch, handler)
        result = await SecurityHeaderScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_cookie_attribute_names_not_substrings(self, monkeypatch):
        headers = dict(_FULL_HEADERS)
        # "secure" in the value/name must not be mistaken for the Secure attribute.
        headers["set-cookie"] = "secure_session=value; Path=/"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers=headers, text="<html></html>")

        _configure(monkeypatch, handler)
        result = await SecurityHeaderScanner().run(_context())
        cookie = [f for f in result.findings if f.category == "insecure_cookie_flags"]

        assert len(cookie) == 1
        assert "Secure" in cookie[0].title
        assert cookie[0].severity == "medium"

    @pytest.mark.asyncio
    async def test_secure_cookie_not_reported(self, monkeypatch):
        headers = dict(_FULL_HEADERS)
        headers["set-cookie"] = "sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Strict"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers=headers, text="<html></html>")

        _configure(monkeypatch, handler)
        result = await SecurityHeaderScanner().run(_context())
        assert not any(f.category == "insecure_cookie_flags" for f in result.findings)

    @pytest.mark.asyncio
    async def test_two_reflected_origins_with_credentials_are_reported(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            headers = dict(_FULL_HEADERS)
            origin = request.headers.get("origin")
            if origin:
                headers["access-control-allow-origin"] = origin
                headers["access-control-allow-credentials"] = "true"
            return httpx.Response(200, headers=headers, text="<html></html>")

        _configure(monkeypatch, handler)
        result = await SecurityHeaderScanner().run(_context())
        cors = [f for f in result.findings if f.category == "permissive_cors_policy"]

        assert len(cors) == 1
        assert cors[0].severity == "high"
        assert "Two unrelated" in cors[0].description

    @pytest.mark.asyncio
    async def test_single_allowlisted_origin_is_not_arbitrary_reflection(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            headers = dict(_FULL_HEADERS)
            headers["access-control-allow-origin"] = "https://cors-probe-one.example.org"
            return httpx.Response(200, headers=headers, text="<html></html>")

        _configure(monkeypatch, handler)
        result = await SecurityHeaderScanner().run(_context())
        assert not any(f.category == "permissive_cors_policy" for f in result.findings)

    @pytest.mark.asyncio
    async def test_wildcard_with_credentials_is_informational_not_high(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            headers = dict(_FULL_HEADERS)
            headers["access-control-allow-origin"] = "*"
            headers["access-control-allow-credentials"] = "true"
            return httpx.Response(200, headers=headers, text="<html></html>")

        _configure(monkeypatch, handler)
        result = await SecurityHeaderScanner().run(_context())
        cors = [f for f in result.findings if f.category == "cors_invalid_wildcard_credentials"]

        assert len(cors) == 1
        assert cors[0].severity == "info"
        assert "browsers reject" in cors[0].description.lower()
