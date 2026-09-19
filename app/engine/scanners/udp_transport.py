"""IPv4/IPv6-safe UDP probe transport.

A small, injectable transport helper used to send a single UDP probe to a
*validated literal IP address* and normalize the observable result into one
of three outcomes: ``"open"``, ``"closed"``, or ``"open|filtered"``.

This module intentionally does very little:

- It never resolves hostnames. The caller (the port scanner / its
  orchestration layer) is responsible for target validation and
  revalidation before this helper is ever invoked. This helper performs one
  additional defensive check -- confirming the address parses as a literal
  IP with :mod:`ipaddress` -- and raises ``ValueError`` if it does not.
- It never uses raw sockets or privileged ports; only a standard
  unprivileged ``SOCK_DGRAM`` socket is used.
- It performs exactly one send/receive attempt per call. Retry and
  verification policy (e.g. requiring two independent attempts before
  reporting a definitive state, as ``port_scanner.py`` already does for
  TCP) belongs to the caller, not to this transport primitive.

Address family selection:

- IPv4 literals use ``socket.AF_INET`` with destination ``(address, port)``.
- IPv6 literals use ``socket.AF_INET6`` with destination
  ``(address, port, 0, 0)`` (flowinfo and scope_id both zero, matching the
  task's required tuple shape).
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Callable

# Bound how much of a UDP response we ever read. Matches the convention
# already used by the existing IPv4-only sync UDP check in
# ``port_scanner.py`` (``sock.recv(512)``); a UDP probe response used only to
# classify port state never needs more than this.
_MAX_RESPONSE_BYTES = 512

# Normalized outcome strings. Nothing outside this set is ever returned.
STATE_OPEN = "open"
STATE_CLOSED = "closed"
STATE_OPEN_FILTERED = "open|filtered"

SocketFactory = Callable[[int, int], socket.socket]


def _validate_literal_address(address: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Confirm ``address`` is a literal IP (never a hostname).

    This is a defensive re-check only. The caller is expected to have
    already validated (and, where relevant, revalidated) the target before
    reaching this helper -- this function performs no DNS resolution of any
    kind and simply refuses to proceed if it is handed something that is
    not a parseable IP literal.
    """
    try:
        return ipaddress.ip_address(address)
    except ValueError as exc:
        raise ValueError(f"udp_transport requires a validated IP literal, got: {address!r}") from exc


def send_udp_probe(
    address: str,
    port: int,
    payload: bytes,
    timeout: float,
    socket_factory: SocketFactory = socket.socket,
) -> str:
    """Send a single UDP probe to ``address``:``port`` and classify the result.

    Args:
        address: A validated literal IPv4 or IPv6 address string. This
            function does not resolve hostnames; passing anything that is
            not a valid IP literal raises ``ValueError`` before any socket
            is created.
        port: Destination UDP port.
        payload: Raw bytes to send as the probe. May be empty.
        timeout: Socket timeout, in seconds, applied to both send and
            receive.
        socket_factory: Optional injectable factory with the same signature
            as ``socket.socket`` (``family, type -> socket``), used by tests
            to substitute a fake socket. Defaults to the real
            ``socket.socket``.

    Returns:
        One of ``"open"``, ``"closed"``, or ``"open|filtered"``.

        - ``"open"``: a response was received from the target.
        - ``"open|filtered"``: no response was observed within the timeout,
            or an ambiguous OS-level error occurred. Silence is never
            reported as proof of an open port.
        - ``"closed"``: an observable refusal was received (connection
            refused, i.e. an ICMP port-unreachable surfaced by the OS as
            ``ConnectionRefusedError``).
    """
    parsed = _validate_literal_address(address)
    family = socket.AF_INET6 if parsed.version == 6 else socket.AF_INET
    destination = (address, port, 0, 0) if parsed.version == 6 else (address, port)

    sock = socket_factory(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        try:
            sock.sendto(payload, destination)
        except ConnectionRefusedError:
            return STATE_CLOSED
        except OSError:
            # Send-time failure without an observable refusal -- we cannot
            # prove the port is closed, only that we could not confirm it
            # is open.
            return STATE_OPEN_FILTERED

        try:
            sock.recv(_MAX_RESPONSE_BYTES)
            return STATE_OPEN
        except ConnectionRefusedError:
            return STATE_CLOSED
        except (socket.timeout, TimeoutError):
            return STATE_OPEN_FILTERED
        except OSError:
            # Some other ambiguous OS-level condition on receive (e.g. a
            # generic ICMP unreachable surfaced differently across
            # platforms). Without an unambiguous refusal we do not claim
            # closed, and without a response we do not claim open.
            return STATE_OPEN_FILTERED
    finally:
        sock.close()

