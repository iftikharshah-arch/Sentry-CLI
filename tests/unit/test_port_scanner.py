import asyncio

import pytest

from app.engine.scanners.port_scanner import (
    TCPAttempt,
    TCPState,
    _check_port,
    _confirm_tcp_result,
    _scan_tcp_ports,
)


class TestCheckPort:
    @pytest.mark.asyncio
    async def test_open_port_detected(self):
        async def accept_and_close(reader, writer):
            writer.close()

        server = await asyncio.start_server(accept_and_close, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            assert await _check_port("127.0.0.1", port, timeout=2.0) is True

    @pytest.mark.asyncio
    async def test_closed_port_detected(self):
        server = await asyncio.start_server(lambda reader, writer: None, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        server.close()
        await server.wait_closed()
        assert await _check_port("127.0.0.1", port, timeout=2.0) is False


class TestTCPClassification:
    @pytest.mark.asyncio
    async def test_two_successful_handshakes_are_open(self, monkeypatch):
        import app.engine.scanners.port_scanner as mod

        async def connected(host, port, timeout):
            return TCPAttempt("connected", 2.5)

        monkeypatch.setattr(mod, "_tcp_attempt", connected)
        result = await _confirm_tcp_result(
            "192.0.2.10", 443, 1.0, TCPAttempt("connected", 3.0)
        )

        assert result.state == TCPState.OPEN
        assert result.transport_confidence == "high"
        assert len(result.attempts) == 2

    @pytest.mark.asyncio
    async def test_one_off_success_is_inconsistent_not_open(self, monkeypatch):
        import app.engine.scanners.port_scanner as mod

        async def refused(host, port, timeout):
            return TCPAttempt("refused", 1.2, "connection_refused")

        monkeypatch.setattr(mod, "_tcp_attempt", refused)
        result = await _confirm_tcp_result(
            "192.0.2.10", 25, 1.0, TCPAttempt("connected", 2.0)
        )

        assert result.state == TCPState.INCONSISTENT
        assert result.transport_confidence == "low"
        assert result.port == 25

    @pytest.mark.asyncio
    async def test_two_timeouts_are_filtered_not_closed(self, monkeypatch):
        import app.engine.scanners.port_scanner as mod

        async def timeout(host, port, timeout):
            return TCPAttempt("timeout", 1000.0, "connect_timeout")

        monkeypatch.setattr(mod, "_tcp_attempt", timeout)
        result = await _confirm_tcp_result(
            "192.0.2.10", 143, 1.0, TCPAttempt("timeout", 1000.0, "connect_timeout")
        )

        assert result.state == TCPState.FILTERED
        assert result.verification_status == "filtered_or_no_response"
        assert len(result.attempts) == 2

    @pytest.mark.asyncio
    async def test_two_refusals_are_confirmed_closed(self, monkeypatch):
        import app.engine.scanners.port_scanner as mod

        async def refused(host, port, timeout):
            return TCPAttempt("refused", 1.2, "connection_refused")

        monkeypatch.setattr(mod, "_tcp_attempt", refused)
        result = await _confirm_tcp_result(
            "192.0.2.10", 110, 1.0, TCPAttempt("refused", 1.0, "connection_refused")
        )
        assert result.state == TCPState.CLOSED
        assert result.verification_status == "confirmed_closed"
        assert len(result.attempts) == 2

    @pytest.mark.asyncio
    async def test_address_scoped_helper_never_merges_hosts(self, monkeypatch):
        import app.engine.scanners.port_scanner as mod

        seen = []

        async def connected(host, port, timeout):
            seen.append(host)
            return TCPAttempt("connected", 1.0)

        monkeypatch.setattr(mod, "_tcp_attempt", connected)
        first = await _scan_tcp_ports("192.0.2.10", [443], 1, 1.0)
        second = await _scan_tcp_ports("192.0.2.11", [443], 1, 1.0)

        assert first[0].state == TCPState.OPEN
        assert second[0].state == TCPState.OPEN
        assert seen == ["192.0.2.10", "192.0.2.10", "192.0.2.11", "192.0.2.11"]
