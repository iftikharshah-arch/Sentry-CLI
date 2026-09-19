"""
WebSocket ticket store -- ADR-0016 / API_CONTRACTS.md v1.0.3 §3.

Opaque, single-use, in-memory tickets scoped to one scan and one user,
valid 30s. NOT a JWT -- ADR-0016 requires atomic single-use consumption
("a race between two upgrade attempts with the same ticket must not
both succeed"), which a stateless JWT cannot provide (a JWT remains
valid for every use until it expires; there is no server-side state to
mark it "already used"). This module is that server-side state.

Concurrency argument for the atomicity requirement: `consume()` below
contains no `await` between reading and mutating `_tickets`. Under
asyncio's single-threaded, cooperative-scheduling model, a coroutine
can only be preempted at an `await` point -- so within `consume()`,
no other coroutine can interleave and observe/mutate the same entry
between the check and the deletion. This satisfies ADR-0016's race
requirement for Phase 1's single-process deployment. It does NOT hold
across multiple worker processes (e.g. `uvicorn --workers N>1`, or a
future multi-process scale-out) since each process has its own
in-memory dict -- ADR-0016 explicitly calls this out as a future item
requiring a shared store (Redis) at that point, not a Phase 1 gap.
"""

import secrets
import time
from dataclasses import dataclass


@dataclass
class _TicketData:
    user_id: str
    scan_id: str
    expires_at: float  # time.monotonic() timestamp


class WSTicketStore:
    def __init__(self) -> None:
        self._tickets: dict[str, _TicketData] = {}

    def issue(self, *, user_id: str, scan_id: str, ttl_seconds: int) -> str:
        self._sweep_expired()

        ticket = secrets.token_urlsafe(32)
        self._tickets[ticket] = _TicketData(
            user_id=user_id, scan_id=scan_id, expires_at=time.monotonic() + ttl_seconds
        )
        return ticket

    def consume(self, ticket: str, *, scan_id: str) -> str | None:
        """
        Validates and atomically consumes a ticket in one step (see
        module docstring for why this is safe under asyncio without an
        explicit lock). Returns the associated user_id if the ticket
        was valid, unused, unexpired, and scoped to `scan_id` --
        otherwise None. Either way, the ticket is removed from the
        store (single-use: a failed attempt doesn't get a second try
        with the same ticket either).
        """
        data = self._tickets.pop(ticket, None)  # pop = lookup + removal in one step, no await between

        if data is None:
            return None
        if data.scan_id != scan_id:
            return None
        if time.monotonic() >= data.expires_at:
            return None

        return data.user_id

    def _sweep_expired(self) -> None:
        now = time.monotonic()
        expired = [t for t, d in self._tickets.items() if d.expires_at <= now]
        for t in expired:
            self._tickets.pop(t, None)


# Process-wide singleton -- Phase 1 is single-process (ADR-0003).
ws_ticket_store = WSTicketStore()
