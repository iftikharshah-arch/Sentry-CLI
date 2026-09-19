"""
Compact synthetic test script for smtp_relay_scanner.py (Round 4,
Prompt 4). Not wired into tests/ -- per EFFICIENCY RULES, a standalone
script with a handful of sharp assertions against a fake in-memory
SMTP transport, no real sockets, no real network.
"""

import asyncio
import sys

sys.path.insert(0, "/home/claude/work/extracted/backend")

from app.engine.scanners.smtp_relay_scanner import run_relay_probe  # noqa: E402


class FakeTransport:
    """Scripted lines in, recorded lines out. No real I/O."""

    def __init__(self, scripted_responses: list[str]):
        # Each entry is one full SMTP line (e.g. "220 mail.example.com ESMTP").
        self._responses = list(scripted_responses)
        self.sent: list[str] = []

    async def read_line(self) -> bytes:
        if not self._responses:
            raise TimeoutError("fake transport exhausted")
        return (self._responses.pop(0) + "\r\n").encode()

    async def write_line(self, line: str) -> None:
        self.sent.append(line)

    def close(self) -> None:
        pass


async def _run():
    failures = []

    def check(name, cond):
        status = "PASS" if cond else "FAIL"
        print(f"[{status}] {name}")
        if not cond:
            failures.append(name)

    # 1. Relay ACCEPTED case: banner, EHLO ok, MAIL FROM ok, RCPT TO 250.
    t1 = FakeTransport([
        "220 mail.example.com ESMTP",
        "250 mail.example.com Hello",
        "250 2.1.0 Sender OK",
        "250 2.1.5 Recipient OK",
    ])
    r1 = await run_relay_probe(t1, "mail.example.com")
    check("accepted case -> outcome=relay_accepted", r1.outcome == "relay_accepted")
    check("accepted case -> QUIT sent", "QUIT" in t1.sent)
    check("accepted case -> DATA never sent", not any("DATA" in line.upper() for line in t1.sent))
    check("accepted case -> data_sent flag is False", r1.data_sent is False)

    # 2. Relay correctly DENIED: RCPT TO gets 550.
    t2 = FakeTransport([
        "220 mail.example.com ESMTP",
        "250 mail.example.com Hello",
        "250 2.1.0 Sender OK",
        "550 5.7.1 Relaying denied",
    ])
    r2 = await run_relay_probe(t2, "mail.example.com")
    check("denied case -> outcome=relay_denied", r2.outcome == "relay_denied")
    check("denied case -> QUIT still sent", "QUIT" in t2.sent)
    check("denied case -> DATA never sent", not any("DATA" in line.upper() for line in t2.sent))

    # 3. Connection-level failure surfaces as unreachable, not a crash.
    t3 = FakeTransport([])  # immediate exhaustion simulates a dead/closed connection
    r3 = await run_relay_probe(t3, "dead.example.com")
    check("no-banner case -> outcome=unreachable", r3.outcome == "unreachable")

    # 4. Multi-line EHLO response (continuation lines) is parsed correctly
    #    and doesn't confuse the code parser into stopping early.
    t4 = FakeTransport([
        "220 mail.example.com ESMTP",
        "250-mail.example.com Hello",
        "250-PIPELINING",
        "250 8BITMIME",
        "250 2.1.0 Sender OK",
        "550 5.7.1 Relaying denied",
    ])
    r4 = await run_relay_probe(t4, "mail.example.com")
    check("multi-line EHLO -> still reaches RCPT stage", r4.rcpt_to_response is not None)
    check("multi-line EHLO -> denied correctly", r4.outcome == "relay_denied")

    # 5. Uses two distinct .invalid envelope addresses (not the target domain).
    check(
        "MAIL FROM / RCPT TO use distinct .invalid domains",
        any("vscan-relay-source.invalid" in line for line in t1.sent)
        and any("vscan-relay-dest.invalid" in line for line in t1.sent),
    )

    print()
    if failures:
        print(f"{len(failures)} FAILURE(S): {failures}")
        sys.exit(1)
    else:
        print("All assertions passed.")


asyncio.run(_run())
