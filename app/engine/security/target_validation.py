"""
SSRF / scope guard -- ThreatModel.md section 3 (Elevation of Privilege),
binding control:

"target validation MUST reject private/loopback/link-local/multicast/
cloud-metadata IP ranges and must resolve domains and re-check the
resolved IP against the same blocklist before any scanner touches it
(DNS rebinding protection -- re-validate at connection time, not just
at submission time)."

This module provides two checkpoints:
1. `validate_target_submission` -- called at POST /api/v1/targets time.
   Format-checks + resolves domains + blocklist-checks the resolved IP.
2. `revalidate_before_connect` -- MUST be called again by any scanner
   immediately before it opens a connection to the target, per the DNS
   rebinding protection requirement. All 12 scanners call this.

BUG FIX (found by Claude A's code review): both functions used to be
plain sync functions that called blocking `socket.gethostbyname()`
directly, invoked with no `await` and no thread executor from `async
def run()` in all 12 scanners AND from both API routes
(app/api/v1/targets.py, app/api/v1/scans.py). Under ARCHITECTURE.md's
single-process model (ADR-0003), a slow/hostile DNS response would
stall the entire event loop -- every other concurrent request and
every WebSocket broadcast, not just the one scan doing the lookup.
Fixed by making both public functions `async def`, running the actual
blocking resolver call in a thread via `asyncio.to_thread` so it no
longer blocks the loop. Every call site (12 scanners + 2 routes) needs
`await` added -- tracked and fixed alongside this change, not left for
someone else to discover.
"""

import asyncio
import ipaddress
import os
import re
import socket
from dataclasses import dataclass
from enum import StrEnum

from app.core.exceptions import AuthorizationError

_DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,}$"
)

# Cloud metadata endpoints -- not always covered by generic private-range
# checks (e.g. 169.254.169.254 is link-local and IS covered, but listed
# explicitly per ThreatModel.md's explicit callout).
_BLOCKED_LITERAL_HOSTS = {
    "169.254.169.254",  # AWS/GCP/Azure metadata
    "metadata.google.internal",
    "metadata.azure.com",
}

_PERMANENTLY_BLOCKED_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
}

# Explicit, opt-in allowlist for authorized lab/test targets that would
# otherwise be rejected as private/loopback/etc. -- e.g. a deliberately
# vulnerable VM on your own private test network (DVWA, Metasploitable,
# a lab box at 192.168.x.x). NOT a general-purpose way to disable SSRF
# protection: this only ever widens the check for CIDR ranges an
# operator has explicitly opted in via VULNSCAN_ALLOWED_TEST_RANGES,
# it never removes the cloud-metadata literal-host block above, and it
# still runs the same blocklist logic against the resolved IP for
# domains (a domain that resolves somewhere else entirely doesn't get
# a pass just because a similarly-named target was allowlisted).
#
# Format: comma-separated CIDR ranges or bare IPs, e.g.
#   VULNSCAN_ALLOWED_TEST_RANGES=192.168.10.0/24,10.0.5.7
#
# If this is running as the multi-tenant web API (app/api/v1/targets.py
# calls the same validate_target_submission this env var affects), set
# this ONLY on trusted operator/admin infrastructure, never as a
# user-controllable setting -- widening it exposes the same SSRF surface
# ThreatModel.md's binding control exists to close, for every submitted
# target, not just your own lab box.
def _load_allowed_test_ranges() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    raw = os.environ.get("VULNSCAN_ALLOWED_TEST_RANGES", "")
    networks = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            # Malformed entry in the env var -- fail closed on THIS
            # entry (skip it, still block by default) rather than
            # letting a typo silently allowlist nothing while looking
            # like it worked, or crash the whole process on startup.
            continue
    return tuple(networks)


_ALLOWED_TEST_RANGES = _load_allowed_test_ranges()


def _is_explicitly_allowed(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in network for network in _ALLOWED_TEST_RANGES)


class TargetType(StrEnum):
    DOMAIN = "domain"
    IP = "ip"


@dataclass(frozen=True)
class ValidatedTarget:
    value: str
    target_type: TargetType
    resolved_ip: str  # the IP that was actually blocklist-checked
    resolved_ips: tuple[str, ...] = ()  # full validated answer set; selected IP remains first


def _is_blocked_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        # Cannot parse -> fail closed.
        return True

    # Metadata endpoints are never eligible for the lab allowlist.
    if ip in _PERMANENTLY_BLOCKED_IPS:
        return True
    if _is_explicitly_allowed(ip_str):
        return False

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or getattr(ip, "is_site_local", False)  # legacy IPv6 site-local; IPv4Address has no such attribute
    )


def _detect_target_type(value: str) -> TargetType:
    try:
        ipaddress.ip_address(value)
        return TargetType.IP
    except ValueError:
        return TargetType.DOMAIN


def _resolve_domain_blocking(domain: str) -> tuple[str, ...]:
    """
    The actual blocking call -- ONLY ever invoked via
    asyncio.to_thread from the async wrappers below, never directly
    from async code. Still stdlib socket, not a real async resolver
    (e.g. dnspython's async resolver, already a project dependency
    for dns_scanner) -- to_thread fixes the event-loop-blocking
    problem but each lookup still ties up a thread-pool worker for
    the OS resolver's full timeout on a hostile/slow target. Using
    the already-available async DNS resolver here instead of
    to_thread(socket.gethostbyname) is a reasonable further
    improvement, not done in this pass to keep the fix scoped to what
    Claude A's review actually flagged.
    """
    try:
        answers = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise AuthorizationError(f"Could not resolve '{domain}'.") from exc
    addresses = tuple(sorted({entry[4][0] for entry in answers}))
    if not addresses:
        raise AuthorizationError(f"Could not resolve '{domain}'.")
    return addresses


def _validate_core_sync(raw_value: str) -> ValidatedTarget:
    """Synchronous core logic. Only call via asyncio.to_thread (see the async wrappers below) -- never directly from async code."""
    value = raw_value.strip().lower()

    if value in _BLOCKED_LITERAL_HOSTS:
        raise AuthorizationError(f"'{value}' is not an allowed scan target.")

    target_type = _detect_target_type(value)

    if target_type == TargetType.IP:
        if _is_blocked_ip(value):
            raise AuthorizationError(f"'{value}' is in a disallowed IP range.")
        return ValidatedTarget(value=value, target_type=target_type, resolved_ip=value, resolved_ips=(value,))

    # Domain: format-check, then resolve, then blocklist-check the
    # RESOLVED ip -- not just the literal domain string.
    if not _DOMAIN_RE.match(value):
        raise AuthorizationError(f"'{raw_value}' is not a valid domain or IP address.")

    resolved_ips = _resolve_domain_blocking(value)
    # Keep the internal seam tolerant of older tests/extensions that
    # supplied the former single-address return value.
    if isinstance(resolved_ips, str):
        resolved_ips = (resolved_ips,)
    if any(_is_blocked_ip(ip) for ip in resolved_ips):
        raise AuthorizationError(
            f"'{value}' has a disallowed DNS address and cannot be scanned."
        )

    return ValidatedTarget(value=value, target_type=target_type, resolved_ip=resolved_ips[0], resolved_ips=tuple(resolved_ips))


async def validate_target_submission(raw_value: str) -> ValidatedTarget:
    """Call (with await) at POST /api/v1/targets time."""
    return await _to_thread_validate(raw_value)


async def revalidate_before_connect(raw_value: str) -> ValidatedTarget:
    """
    MUST be called (with await) again immediately before any scanner
    opens a connection to the target (DNS rebinding protection -- the
    domain may have re-resolved to a blocked IP since submission time).
    """
    return await _to_thread_validate(raw_value)


async def _to_thread_validate(raw_value: str) -> ValidatedTarget:
    return await asyncio.to_thread(_validate_core_sync, raw_value)
