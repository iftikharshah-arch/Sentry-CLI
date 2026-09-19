"""
Tests for app/scanners/service_scanner.py's _grab_passive_banner logic.

Real loopback servers, genuinely executed live during development
(both cases below match a confirmed successful live run) -- see
test_port_scanner.py's docstring for why real sockets are used
instead of mocks for this class of scanner.
"""

import asyncio

import pytest

from app.engine.scanners.service_scanner import _grab_passive_banner


class TestGrabPassiveBanner:
    @pytest.mark.asyncio
    async def test_captures_banner_sent_immediately(self):
        async def handle(reader, writer):
            writer.write(b"SSH-2.0-OpenSSH_8.9\r\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            banner, raw = await _grab_passive_banner("127.0.0.1", port, timeout=2.0)
            assert banner == "SSH-2.0-OpenSSH_8.9"
            assert raw == b"SSH-2.0-OpenSSH_8.9\r\n"

    @pytest.mark.asyncio
    async def test_silent_server_times_out_to_none(self):
        async def handle(reader, writer):
            await asyncio.sleep(5)  # never sends anything within the test's timeout
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            banner, raw = await _grab_passive_banner("127.0.0.1", port, timeout=0.5)
            assert banner is None
            assert raw == b""

    @pytest.mark.asyncio
    async def test_unreachable_port_returns_none(self):
        server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        server.close()
        await server.wait_closed()

        banner, raw = await _grab_passive_banner("127.0.0.1", port, timeout=2.0)
        assert banner is None
        assert raw == b""
