"""
WebSocket connection manager.

SCAN_MANAGER.md §5: "Broadcast channel: WebSocket topic scoped per
scan_id ... Multiple browser tabs/clients may subscribe to the same
scan; the manager broadcasts to all subscribers of that scan_id."

Per ARCHITECTURE.md §5, WS is a notification layer, not the source of
truth -- if a broadcast fails to reach a client (e.g. it disconnected),
that's fine; the client falls back to GET /scans/{id}.
"""

import asyncio
import uuid
from collections import defaultdict, deque
from typing import Any

from fastapi import WebSocket

from app.core.logging import get_logger
from app.core.metrics import WEBSOCKET_CONNECTIONS, WEBSOCKET_REPLAYED_EVENTS

logger = get_logger("app.websocket")


class ScanWebSocketManager:
    def __init__(self, session_factory=None) -> None:
        self._session_factory = session_factory
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)
        self._events: dict[str, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=500))
        self._sequences: dict[str, int] = defaultdict(int)

    async def connect(self, scan_id: str, websocket: WebSocket, *, after_sequence: int = 0) -> None:
        await websocket.accept()
        WEBSOCKET_CONNECTIONS.inc()
        self._connections[scan_id].add(websocket)
        events = self._events.get(scan_id, ())
        if self._session_factory is not None:
            from app.repositories.scan_event_repository import ScanEventRepository
            try:
                async with self._session_factory() as session:
                    events = await ScanEventRepository(session).after(uuid.UUID(scan_id), after_sequence)
            except Exception as exc:
                # WebSocket replay is an observability aid, never a reason to
                # reject a live connection or interfere with the scan itself.
                logger.warning("websocket_replay_persistence_failed", extra={"scan_id": scan_id, "error": str(exc)})
        for event in events:
            if int(event.get("event_sequence", 0)) > after_sequence:
                await websocket.send_json(event)
                WEBSOCKET_REPLAYED_EVENTS.inc()

    def disconnect(self, scan_id: str, websocket: WebSocket) -> None:
        self._connections[scan_id].discard(websocket)
        if not self._connections[scan_id]:
            self._connections.pop(scan_id, None)

    async def broadcast(self, scan_id: str, payload: dict[str, Any]) -> None:
        if self._session_factory is not None:
            from app.repositories.scan_event_repository import ScanEventRepository
            try:
                async with self._session_factory() as session:
                    payload = await ScanEventRepository(session).append(uuid.UUID(scan_id), payload)
            except Exception as exc:
                # Notification/replay persistence must fail open. The source of
                # truth remains the Scan row and scanner results.
                logger.warning("websocket_event_persistence_failed", extra={"scan_id": scan_id, "error": str(exc)})
                self._sequences[scan_id] += 1
                payload = {**payload, "event_sequence": self._sequences[scan_id]}
        else:
            self._sequences[scan_id] += 1
            payload = {**payload, "event_sequence": self._sequences[scan_id]}
        self._events[scan_id].append(payload)
        subscribers = list(self._connections.get(scan_id, ()))
        if not subscribers:
            return

        # Perf pass (Claude B): previously awaited each ws.send_json in
        # sequence, so N subscribers to the same scan paid N x the
        # per-send latency before the broadcast call returned (and, on
        # scan progress ticks, that's on the orchestration hot path).
        # Fire all sends concurrently instead -- same per-socket
        # try/except-and-disconnect behavior, same "best effort, WS
        # isn't the source of truth" semantics (ARCHITECTURE.md §5),
        # just no longer serialized.
        async def _send(ws: WebSocket) -> None:
            try:
                await ws.send_json(payload)
            except Exception as exc:
                logger.warning("websocket_broadcast_failed", extra={"scan_id": scan_id, "error": str(exc)})
                self.disconnect(scan_id, ws)

        await asyncio.gather(*(_send(ws) for ws in subscribers))


# Process-wide singleton -- Phase 1 runs a single backend process
# (ARCHITECTURE.md §6), so in-memory state here is sufficient. Would
# need a pub/sub backend (Redis) if scaled to multiple processes.
from app.db.session import AsyncSessionLocal

scan_ws_manager = ScanWebSocketManager(AsyncSessionLocal)
