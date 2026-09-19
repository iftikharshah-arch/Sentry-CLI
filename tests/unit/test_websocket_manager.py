"""
Tests for app/websocket/manager.py's ScanWebSocketManager.

This used to test a hand-mirrored reimplementation because
fastapi.WebSocket wasn't importable in the old sandbox -- it is now,
but a real WebSocket still needs an actual ASGI connection to
construct, which is impractical for a pure unit test. This imports
and tests the REAL ScanWebSocketManager class directly (not a mirror),
using a minimal duck-typed fake only for the `websocket` argument
itself -- a standard, legitimate testing technique on its own merits,
not a workaround for missing infra.
"""

from typing import Any

import pytest

from app.websocket.manager import ScanWebSocketManager


class _FakeWebSocket:
    """Duck-typed stand-in for fastapi.WebSocket -- only the methods
    ScanWebSocketManager actually calls."""

    def __init__(self, *, fail_on_send: bool = False):
        self.accepted = False
        self.sent_payloads: list[dict] = []
        self._fail_on_send = fail_on_send

    async def accept(self) -> None:
        self.accepted = True

    async def send_json(self, payload: dict) -> None:
        if self._fail_on_send:
            raise ConnectionError("simulated dropped connection")
        self.sent_payloads.append(payload)


class TestScanWebSocketManager:
    @pytest.mark.asyncio
    async def test_connect_accepts_and_tracks(self):
        manager = ScanWebSocketManager()
        ws = _FakeWebSocket()

        await manager.connect("scan-1", ws)

        assert ws.accepted is True
        assert ws in manager._connections["scan-1"]

    @pytest.mark.asyncio
    async def test_broadcast_delivers_to_all_subscribers_of_that_scan(self):
        manager = ScanWebSocketManager()
        ws1, ws2 = _FakeWebSocket(), _FakeWebSocket()
        await manager.connect("scan-1", ws1)
        await manager.connect("scan-1", ws2)

        await manager.broadcast("scan-1", {"status": "RUNNING"})

        assert ws1.sent_payloads == [{"status": "RUNNING", "event_sequence": 1}]
        assert ws2.sent_payloads == [{"status": "RUNNING", "event_sequence": 1}]

    @pytest.mark.asyncio
    async def test_broadcast_does_not_cross_scan_boundaries(self):
        manager = ScanWebSocketManager()
        ws1 = _FakeWebSocket()
        await manager.connect("scan-1", ws1)

        await manager.broadcast("scan-2", {"status": "RUNNING"})

        assert ws1.sent_payloads == []

    def test_disconnect_removes_from_tracking(self):
        manager = ScanWebSocketManager()
        ws = _FakeWebSocket()
        manager._connections["scan-1"].add(ws)

        manager.disconnect("scan-1", ws)

        assert "scan-1" not in manager._connections

    def test_disconnect_unknown_websocket_does_not_crash(self):
        manager = ScanWebSocketManager()
        ws = _FakeWebSocket()
        manager.disconnect("scan-1", ws)  # never connected -- should be a no-op, not an error

    @pytest.mark.asyncio
    async def test_broadcast_self_heals_on_a_dropped_connection(self):
        """
        The resilience behavior this class exists to provide: one
        subscriber failing to receive a message must not prevent
        delivery to the others, and the failed one gets cleaned up.
        """
        manager = ScanWebSocketManager()
        good_ws = _FakeWebSocket()
        bad_ws = _FakeWebSocket(fail_on_send=True)
        await manager.connect("scan-1", good_ws)
        await manager.connect("scan-1", bad_ws)

        await manager.broadcast("scan-1", {"status": "RUNNING"})

        assert good_ws.sent_payloads == [{"status": "RUNNING", "event_sequence": 1}]  # good one still got it
        assert bad_ws not in manager._connections["scan-1"]  # bad one was cleaned up

    @pytest.mark.asyncio
    async def test_broadcast_to_scan_with_no_subscribers_does_not_crash(self):
        manager = ScanWebSocketManager()
        await manager.broadcast("nonexistent-scan", {"status": "RUNNING"})

    @pytest.mark.asyncio
    async def test_broadcast_failure_is_logged_with_exception_detail(self, caplog):
        """
        Covers the fix found during the exception-handling review:
        this used to log zero detail about *why* a broadcast failed,
        making a real bug (e.g. a bad payload) indistinguishable from
        an ordinary client disconnect.
        """
        import logging

        manager = ScanWebSocketManager()
        bad_ws = _FakeWebSocket(fail_on_send=True)
        await manager.connect("scan-1", bad_ws)

        with caplog.at_level(logging.WARNING, logger="app.websocket"):
            await manager.broadcast("scan-1", {"status": "RUNNING"})

        assert any(
            "simulated dropped connection" in getattr(record, "error", "") for record in caplog.records
        )
