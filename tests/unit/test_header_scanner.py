import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ModuleStatus, ScanContext
from app.engine.scanners.header_scanner import HeaderScanner


def _mock_client(headers: dict, status_code: int = 200):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, headers=headers, text="<html></html>")

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


class TestHeaderScanner:
    @pytest.mark.asyncio
    async def test_captures_all_response_headers(self, monkeypatch):
        import app.engine.scanners.header_scanner as mod

        headers = {"server": "nginx/1.18.0", "x-powered-by": "PHP/8.1", "cache-control": "no-store"}
        monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: _mock_client(headers))
        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        scanner = HeaderScanner()
        context = ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")
        result = await scanner.run(context)

        assert result.status == ModuleStatus.SUCCESS
        captured = result.raw_data["headers"]
        assert captured.get("server") == "nginx/1.18.0"
        assert captured.get("x-powered-by") == "PHP/8.1"
        assert result.raw_data["status_code"] == 200

    @pytest.mark.asyncio
    async def test_no_service_reachable_returns_empty_headers(self, monkeypatch):
        import app.engine.scanners.header_scanner as mod

        async def always_fail_get(client, url, follow_redirects=True):
            return None

        monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: _mock_client({}))
        monkeypatch.setattr(mod, "safe_get", always_fail_get)
        monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)

        scanner = HeaderScanner()
        context = ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")
        result = await scanner.run(context)

        assert result.status == ModuleStatus.SUCCESS
        assert result.raw_data["headers"] == {}
