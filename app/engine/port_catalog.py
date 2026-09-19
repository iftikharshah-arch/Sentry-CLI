"""Static, dependency-free catalogue of TCP ports for scan-selection.

This module defines named, immutable, ordered groups of TCP port numbers
that other code (CLI, scan profiles, scanners) may use to build a list of
ports to scan. It contains no networking code and performs no scanning.

Important: membership in a group is a *scan-selection convenience only*.
It is never evidence that a service is actually running on a given port.
Only a scanner module's own live probe result (e.g. ``port_scanner``'s
confirmed-open TCP state) may be used to claim a port is open or that a
service is present.

See ``docs/PORT_SCANNING.md`` for the service/admin rationale behind each
port in each group.
"""

from __future__ import annotations

_MIN_PORT = 1
_MAX_PORT = 65535

# --------------------------------------------------------------------------
# Group definitions
# --------------------------------------------------------------------------

# Exactly the legacy 20-port list used by the existing "fast" scan mode
# (app/engine/scanners/port_scanner.py). Do not reorder or edit without
# also updating that scanner, since this tuple documents/mirrors it but is
# not currently wired into it (see HANDOFF for integration notes).
FAST: tuple[int, ...] = (
    21, 22, 25, 53, 80, 110, 143, 443, 445, 587,
    993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 27017,
)

# Ports outside the 1-1000 well-known range that "standard" mode scanning
# should add on top of 1-1000 (+27017, handled elsewhere).
STANDARD_EXTRA: tuple[int, ...] = (
    1521, 2049, 2375, 2376, 3000, 5000, 5001, 5601, 5985, 5986,
    6443, 8000, 8008, 8081, 8088, 8181, 8443, 8888, 9000, 9001,
    9090, 9200, 9300, 11211, 15672, 50000,
)

# Common web / application-server ports.
WEB: tuple[int, ...] = (
    80, 443, 3000, 5000, 5001, 8000, 8008, 8080, 8081,
    8088, 8181, 8443, 8888, 9000, 9090,
)

# Database and datastore ports.
DATABASE: tuple[int, ...] = (
    1433, 1521, 3306, 5432, 6379, 9200, 9300, 11211, 27017,
)

# Container/orchestration and remote-administration ports.
CLOUD_ADMIN: tuple[int, ...] = (
    2375, 2376, 5601, 5985, 5986, 6443,
)

# Ports whose exposure is disproportionately associated with high-impact
# findings (unauthenticated admin APIs, default-credential datastores,
# lateral-movement services, message brokers with weak default configs).
HIGH_VALUE: tuple[int, ...] = (
    445, 1433, 1521, 2375, 2376, 3306, 3389, 5432,
    6379, 6443, 9200, 11211, 15672, 27017, 50000,
)

PORT_GROUPS: dict[str, tuple[int, ...]] = {
    "fast": FAST,
    "standard-extra": STANDARD_EXTRA,
    "web": WEB,
    "database": DATABASE,
    "cloud-admin": CLOUD_ADMIN,
    "high-value": HIGH_VALUE,
}


def _validate_catalog() -> None:
    """Fail fast at import time if a group is malformed.

    Every port must be a plain int in [1, 65535], and no group may
    contain a duplicate. This runs once at module import.
    """
    for name, ports in PORT_GROUPS.items():
        if not isinstance(ports, tuple):
            raise TypeError(f"port group {name!r} must be a tuple, got {type(ports).__name__}")
        seen: set[int] = set()
        for port in ports:
            if isinstance(port, bool) or not isinstance(port, int):
                raise TypeError(f"port group {name!r} contains a non-integer port: {port!r}")
            if not (_MIN_PORT <= port <= _MAX_PORT):
                raise ValueError(f"port group {name!r} contains an out-of-range port: {port!r}")
            if port in seen:
                raise ValueError(f"port group {name!r} contains a duplicate port: {port!r}")
            seen.add(port)


_validate_catalog()


def normalize_group_name(name: str) -> str:
    """Normalize a user/CLI-supplied group name for lookup.

    Trims whitespace and lower-cases the name. Does not validate that the
    resulting name exists in ``PORT_GROUPS``; use :func:`get_group` (or
    check membership in ``PORT_GROUPS`` yourself) for that.
    """
    if not isinstance(name, str):
        raise TypeError(f"group name must be a string, got {type(name).__name__}")
    return name.strip().lower()


def get_group(name: str) -> tuple[int, ...]:
    """Return the immutable, ordered port tuple for a named group.

    Raises:
        KeyError: if ``name`` (after normalization) is not a known group.
    """
    normalized = normalize_group_name(name)
    try:
        return PORT_GROUPS[normalized]
    except KeyError:
        known = ", ".join(sorted(PORT_GROUPS))
        raise KeyError(f"unknown port group {name!r}; known groups: {known}") from None


def available_groups() -> tuple[str, ...]:
    """Return the known group names in a stable, sorted order."""
    return tuple(sorted(PORT_GROUPS))

