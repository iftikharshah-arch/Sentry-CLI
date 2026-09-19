import httpx
import pytest

from tests.conftest import async_noop_revalidate

from app.engine.scanners.base import ScanContext
from app.engine.scanners.command_injection_scanner import CommandInjectionScanner


def _configure(monkeypatch, handler):
    import app.engine.scanners.command_injection_scanner as mod

    monkeypatch.setattr(
        mod, "make_client", lambda *_a, **_kw: httpx.AsyncClient(transport=httpx.MockTransport(handler))
    )
    monkeypatch.setattr(mod, "revalidate_before_connect", async_noop_revalidate)


def _context():
    return ScanContext(target_value="example.com", target_type="domain", resolved_ip="93.184.216.34")


class TestCommandInjectionScanner:
    @pytest.mark.asyncio
    async def test_marker_confirmed_when_token_appears_without_verbatim_reflection(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("cmd", request.url.params.get("vscan_probe", ""))
            if "echo " in value and ";" in value:
                # Simulate a shell that executed `echo <token>` -- only the
                # token itself comes back, not the raw payload string.
                token = value.split("echo ", 1)[1]
                return httpx.Response(200, text=f"output: {token}")
            return httpx.Response(200, text="normal baseline response, nothing interesting here")

        _configure(monkeypatch, handler)
        result = await CommandInjectionScanner().run(_context())

        assert len(result.findings) == 1
        assert result.findings[0].category == "command_injection"
        assert result.findings[0].verification_status == "confirmed"
        assert result.raw_data["verification_status"] == "confirmed"

    @pytest.mark.asyncio
    async def test_verbatim_reflection_is_not_confirmed(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("cmd", request.url.params.get("vscan_probe", ""))
            # Echoes the raw input back verbatim -- a static reflecting
            # page, not command execution.
            return httpx.Response(200, text=f"You searched for: {value}")

        _configure(monkeypatch, handler)
        result = await CommandInjectionScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["confirmed_indicators"] == []

    @pytest.mark.asyncio
    async def test_target_that_never_answers_probes_is_inconclusive_not_clean(self, monkeypatch):
        """Regression test for the silent-failure bug Claude #1 confirmed:
        marker_probes_sent/time_probes_sent counted attempts, not
        responses, so a target that answers baseline controls but drops
        every actual probe used to report identically to a genuinely
        clean, fully-tested target."""

        def handler(request: httpx.Request) -> httpx.Response:
            value = request.url.params.get("cmd", request.url.params.get("vscan_probe", ""))
            if value in ("vscan-control-1", "vscan-control-2"):
                return httpx.Response(200, text="normal baseline response")
            raise httpx.TimeoutException("simulated stalled probe", request=request)

        _configure(monkeypatch, handler)
        result = await CommandInjectionScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["verification_status"] == "inconclusive_target_unresponsive"
        assert result.raw_data["marker_probes_answered"] == 0
        assert result.raw_data["marker_probes_attempted"] > 0

    @pytest.mark.asyncio
    async def test_clean_fully_answered_target_is_not_detected_not_inconclusive(self, monkeypatch):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="normal baseline response, nothing interesting here")

        _configure(monkeypatch, handler)
        result = await CommandInjectionScanner().run(_context())

        assert result.findings == []
        assert result.raw_data["verification_status"] == "not_detected"
        assert result.raw_data["marker_probes_answered"] == result.raw_data["marker_probes_attempted"]
