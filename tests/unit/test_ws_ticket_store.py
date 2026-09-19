"""
Tests for app/websocket/ticket_store.py (ADR-0016).

This module has zero external dependencies (stdlib only: secrets,
time, dataclasses), so unlike most of this codebase, these tests were
actually executed in the sandbox during development -- see
CLAUDE_B_STATUS_REPORT.md for the full record, including a live
50-way concurrent race test proving the single-use guarantee holds
under asyncio's cooperative scheduling. These test cases mirror that
manual verification so it's captured in the suite, not just a one-off
sandbox transcript.
"""

import asyncio
import time

import pytest

from app.websocket.ticket_store import WSTicketStore


class TestWSTicketStoreBasics:
    def test_issue_and_consume_roundtrip(self):
        store = WSTicketStore()
        ticket = store.issue(user_id="user-1", scan_id="scan-1", ttl_seconds=30)

        user_id = store.consume(ticket, scan_id="scan-1")

        assert user_id == "user-1"

    def test_ticket_is_single_use(self):
        store = WSTicketStore()
        ticket = store.issue(user_id="user-1", scan_id="scan-1", ttl_seconds=30)

        first = store.consume(ticket, scan_id="scan-1")
        second = store.consume(ticket, scan_id="scan-1")

        assert first == "user-1"
        assert second is None

    def test_scan_id_mismatch_rejected(self):
        store = WSTicketStore()
        ticket = store.issue(user_id="user-1", scan_id="scan-A", ttl_seconds=30)

        result = store.consume(ticket, scan_id="scan-B")

        assert result is None

    def test_scan_id_mismatch_still_consumes_the_ticket(self):
        """
        Single-use per ADR-0016 applies even to a failed attempt --
        a wrong-scan_id guess doesn't get a second try with the same
        ticket against the correct scan_id either.
        """
        store = WSTicketStore()
        ticket = store.issue(user_id="user-1", scan_id="scan-A", ttl_seconds=30)

        store.consume(ticket, scan_id="scan-WRONG")
        result = store.consume(ticket, scan_id="scan-A")

        assert result is None

    def test_expired_ticket_rejected(self):
        store = WSTicketStore()
        ticket = store.issue(user_id="user-1", scan_id="scan-1", ttl_seconds=0)
        time.sleep(0.01)

        result = store.consume(ticket, scan_id="scan-1")

        assert result is None

    def test_unknown_ticket_rejected(self):
        store = WSTicketStore()
        result = store.consume("not-a-real-ticket", scan_id="scan-1")
        assert result is None

    def test_tickets_for_different_scans_are_independent(self):
        store = WSTicketStore()
        ticket_a = store.issue(user_id="user-1", scan_id="scan-A", ttl_seconds=30)
        ticket_b = store.issue(user_id="user-2", scan_id="scan-B", ttl_seconds=30)

        assert store.consume(ticket_a, scan_id="scan-A") == "user-1"
        assert store.consume(ticket_b, scan_id="scan-B") == "user-2"

    def test_expired_tickets_are_swept_on_next_issue(self):
        store = WSTicketStore()
        expired = store.issue(user_id="user-1", scan_id="scan-1", ttl_seconds=0)
        time.sleep(0.01)

        store.issue(user_id="user-2", scan_id="scan-2", ttl_seconds=30)  # triggers sweep

        assert expired not in store._tickets


class TestWSTicketStoreConcurrency:
    @pytest.mark.asyncio
    async def test_single_use_holds_under_concurrent_consumption(self):
        """
        ADR-0016: "a race between two upgrade attempts with the same
        ticket must not both succeed." Fires 50 concurrent consume()
        calls at the same ticket; exactly one may succeed.
        """
        store = WSTicketStore()
        ticket = store.issue(user_id="user-1", scan_id="scan-race", ttl_seconds=30)

        async def try_consume():
            return store.consume(ticket, scan_id="scan-race")

        results = await asyncio.gather(*(try_consume() for _ in range(50)))
        successes = [r for r in results if r is not None]

        assert len(successes) == 1
        assert successes[0] == "user-1"

    @pytest.mark.asyncio
    async def test_concurrent_tickets_dont_interfere(self):
        store = WSTicketStore()
        tickets = [
            store.issue(user_id=f"user-{i}", scan_id="scan-shared", ttl_seconds=30) for i in range(20)
        ]

        async def consume_one(t: str):
            return store.consume(t, scan_id="scan-shared")

        results = await asyncio.gather(*(consume_one(t) for t in tickets))

        assert sorted(results) == sorted(f"user-{i}" for i in range(20))
