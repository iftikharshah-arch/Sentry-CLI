import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ModuleStatus, ScanContext
from app.engine.scanners.http_method_scanner import HTTPMethodScanner


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


def _configure(monkeypatch, handler):
    import app.engine.scanners.http_method_scanner as mod
    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


class TestHTTPMethodScanner:
    @pytest.mark.asyncio
    async def test_advertised_put_delete_are_inventory_not_findings(self, monkeypatch):
        methods_seen = []
        def handler(request):
            methods_seen.append(request.method)
            return httpx.Response(200, headers={"allow": "GET, PUT, DELETE, CONNECT"})
        _configure(monkeypatch, handler)
        result = await HTTPMethodScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["unverified_advertised_methods"] == ["CONNECT", "DELETE", "PUT"]
        assert "PUT" not in methods_seen and "DELETE" not in methods_seen and "CONNECT" not in methods_seen

    @pytest.mark.asyncio
    async def test_trace_status_without_marker_echo_is_not_confirmed(self, monkeypatch):
        def handler(request):
            if request.method == "OPTIONS":
                return httpx.Response(200, headers={"allow": "GET, TRACE"})
            return httpx.Response(200, text="TRACE accepted but request was not echoed")
        _configure(monkeypatch, handler)
        result = await HTTPMethodScanner().run(_context())
        assert result.findings == []
        assert result.raw_data["method_verification"]["TRACE"]["verification_status"] == "not_confirmed"

    @pytest.mark.asyncio
    async def test_trace_unique_marker_echo_creates_configuration_finding(self, monkeypatch):
        def handler(request):
            if request.method == "OPTIONS":
                return httpx.Response(200, headers={"allow": "GET, TRACE"})
            if request.method == "GET":
                return httpx.Response(200, text="base page")
            marker = request.headers["x-vscan-trace"]
            return httpx.Response(
                200,
                headers={"content-type": "message/http"},
                text=f"TRACE / HTTP/1.1\r\nX-VScan-Trace: {marker}\r\n",
            )
        _configure(monkeypatch, handler)
        result = await HTTPMethodScanner().run(_context())
        assert len(result.findings) == 1
        assert result.findings[0].category == "http_trace_enabled"
        assert result.findings[0].verification_status == "confirmed"

    @pytest.mark.asyncio
    async def test_safe_methods_create_no_findings(self, monkeypatch):
        def handler(request):
            return httpx.Response(200, headers={"allow": "GET, POST, HEAD, OPTIONS"})
        _configure(monkeypatch, handler)
        result = await HTTPMethodScanner().run(_context())
        assert result.findings == []

    @pytest.mark.asyncio
    async def test_options_failure_is_module_failure_without_sensitive_error_text(self, monkeypatch):
        def handler(request):
            raise httpx.ConnectTimeout("internal network detail", request=request)
        _configure(monkeypatch, handler)
        result = await HTTPMethodScanner().run(_context())
        assert result.status == ModuleStatus.FAILURE
        assert result.error_message == "ConnectTimeout"
        assert "internal network detail" not in str(result.raw_data)
