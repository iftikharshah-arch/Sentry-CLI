import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.sqli_scanner import SQLiScanner


def _configure(monkeypatch, handler):
    import app.engine.scanners.sqli_scanner as mod

    monkeypatch.setattr(mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


class TestSQLiScanner:
    @pytest.mark.asyncio
    async def test_reports_reproduced_probe_specific_error_as_medium(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("id", "")
            if "'" in value:
                return httpx.Response(500, text="You have an error in your SQL syntax near quote")
            return httpx.Response(200, text="<html>normal response with sufficient baseline content</html>")

        _configure(monkeypatch, handler)
        result = await SQLiScanner().run(_context())

        assert len(result.findings) == 1
        assert result.findings[0].category == "sqli_indicator"
        assert result.findings[0].severity == "medium"
        assert "mysql_syntax" in result.findings[0].evidence
        assert result.raw_data["controls_collected"] == 2
        assert result.raw_data["verified_indicators"]

    @pytest.mark.asyncio
    async def test_generic_sql_text_already_in_baseline_is_not_reported(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="Article: You have an error in your SQL syntax near quote")

        _configure(monkeypatch, handler)
        result = await SQLiScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["control_signature_classes"] == ["mysql_syntax"]

    @pytest.mark.asyncio
    async def test_non_reproducible_error_is_suppressed(self, monkeypatch):
        triggered = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal triggered
            value = request.url.params.get("id", "")
            if "'" in value:
                triggered += 1
                if triggered == 1:
                    return httpx.Response(500, text="You have an error in your SQL syntax near quote")
            return httpx.Response(200, text="<html>normal response with sufficient baseline content</html>")

        _configure(monkeypatch, handler)
        result = await SQLiScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["verified_indicators"] == []

    @pytest.mark.asyncio
    async def test_no_baseline_means_no_test_and_no_finding(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            # determine_base_url also fails; subsequent HTTP attempts remain unavailable.
            raise httpx.ConnectError("unreachable", request=request)

        _configure(monkeypatch, handler)
        result = await SQLiScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["verification_status"] == "not_tested_no_baseline"

    @pytest.mark.asyncio
    async def test_clean_responses_produce_no_finding(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="<html>normal response</html>")

        _configure(monkeypatch, handler)
        result = await SQLiScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["verification_status"] == "not_detected"
