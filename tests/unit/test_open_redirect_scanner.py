import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.open_redirect_scanner import OpenRedirectScanner


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


def _configure(monkeypatch, handler):
    import app.engine.scanners.open_redirect_scanner as mod
    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


class TestOpenRedirectScanner:
    @pytest.mark.asyncio
    async def test_external_location_is_reproduced_and_confirmed(self, monkeypatch):
        def handler(request):
            value = request.url.params.get("redirect")
            if value and value.startswith("https://open-redirect-probe.example.com/"):
                return httpx.Response(302, headers={"location": value})
            return httpx.Response(200)
        _configure(monkeypatch, handler)
        result = await OpenRedirectScanner().run(_context())

        assert len(result.findings) == 1
        assert result.findings[0].verification_status == "confirmed"
        assert result.findings[0].parameter_name == "redirect"

    @pytest.mark.asyncio
    async def test_never_follows_external_redirect(self, monkeypatch):
        def handler(request):
            if request.url.host == "open-redirect-probe.example.com":
                raise AssertionError("redirect target must never be requested")
            value = request.url.params.get("url")
            if value and value.startswith("https://open-redirect-probe.example.com/"):
                return httpx.Response(302, headers={"location": value})
            return httpx.Response(200)
        _configure(monkeypatch, handler)
        result = await OpenRedirectScanner().run(_context())
        assert len(result.findings) == 1
        assert result.raw_data["redirects_followed"] is False

    @pytest.mark.asyncio
    async def test_relative_redirect_is_not_open_redirect(self, monkeypatch):
        def handler(request):
            return httpx.Response(302, headers={"location": "/login"})
        _configure(monkeypatch, handler)
        result = await OpenRedirectScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_same_origin_absolute_redirect_is_rejected(self, monkeypatch):
        def handler(request):
            return httpx.Response(302, headers={"location": "https://example.com/login"})
        _configure(monkeypatch, handler)
        result = await OpenRedirectScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_probe_hostname_as_userinfo_is_rejected(self, monkeypatch):
        def handler(request):
            value = request.url.params.get("next", "")
            if value.startswith("https://open-redirect-probe.example.com/"):
                return httpx.Response(302, headers={"location": "https://open-redirect-probe.example.com@evil.example/vscan-x"})
            return httpx.Response(200)
        _configure(monkeypatch, handler)
        result = await OpenRedirectScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_non_reproducible_redirect_is_suppressed(self, monkeypatch):
        count = 0
        def handler(request):
            nonlocal count
            value = next((v for v in request.url.params.values() if v.startswith("https://open-redirect")), None)
            if value:
                count += 1
                if count == 1:
                    return httpx.Response(302, headers={"location": value})
            return httpx.Response(200)
        _configure(monkeypatch, handler)
        result = await OpenRedirectScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_clean_target_has_no_findings(self, monkeypatch):
        _configure(monkeypatch, lambda request: httpx.Response(200))
        result = await OpenRedirectScanner().run(_context())
        assert result.findings == []
