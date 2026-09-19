"""Safe parsing/validation for CLI port-selector strings.

This module is pure parsing and validation. It never opens sockets, never
touches the filesystem or network, and never invokes a scan. It converts a
selector string such as::

    "80,443,8000-8010,@web,@database"

into a deduplicated, first-seen-ordered tuple of validated port numbers.

Grammar
-------
A selector is a comma-separated list of one or more *items*. Each item is one
of:

- a single decimal port number, e.g. ``80``
- an inclusive numeric range ``start-end``, e.g. ``8000-8010``
- a group reference ``@group-name``, where ``group-name`` must be a key in
  :data:`app.engine.port_catalog.PORT_GROUPS`

Whitespace around items (and around the two sides of a range) is stripped
before validation. Whitespace-only or empty items are rejected -- they are
never silently dropped.

Validation rules
-----------------
- Ports must be valid decimal integers with no sign, no leading ``+``, and no
  extra characters. Ports must satisfy ``1 <= port <= 65535`` (port 0 and
  anything above 65535 is rejected).
- Ranges must have ``start <= end``. Reversed ranges (``end < start``) are
  rejected outright -- they are never silently swapped.
- A range's expansion size (``end - start + 1``) must not exceed
  :data:`MAX_RANGE_SIZE`. This bounds how much memory/work a single selector
  can request, since a selector is otherwise attacker/user controlled text.
- Group names must exist in ``PORT_GROUPS``. Unknown groups are rejected.
- The overall selector string must not be empty or whitespace-only.
- Duplicate ports (whether from repeated items, overlapping ranges, or
  overlapping groups) are removed. The *first* occurrence's position
  determines order in the result; later duplicates are dropped, not moved.

Nothing here is silently repaired: malformed input always raises
:class:`PortSelectorError` rather than being widened, narrowed, or
reinterpreted into something "close enough".
"""

from __future__ import annotations

from app.engine.port_catalog import PORT_GROUPS

__all__ = [
    "PortSelectorError",
    "MIN_PORT",
    "MAX_PORT",
    "MAX_RANGE_SIZE",
    "parse_port_selector",
]

#: Smallest allowed port number (inclusive). Port 0 is not a real service
#: port and is explicitly rejected.
MIN_PORT = 1

#: Largest allowed port number (inclusive); the top of the 16-bit port space.
MAX_PORT = 65535

#: Maximum number of ports a single numeric range item may expand to. This
#: is a documented safety limit that keeps a single selector from forcing an
#: unbounded (or merely huge) expansion -- e.g. "1-65535" is rejected instead
#: of silently producing 65535 ports. Callers that need more ports must pass
#: multiple explicit range items.
MAX_RANGE_SIZE = 1024


class PortSelectorError(ValueError):
    """Raised for any malformed or unsafe port-selector input.

    A single exception type is used (rather than several) so CLI code can
    catch it once and print a concise usage error, e.g.::

        try:
            ports = parse_port_selector(args.ports)
        except PortSelectorError as exc:
            raise SystemExit(f"invalid --ports value: {exc}")
    """


def _parse_single_port(text: str, *, item: str) -> int:
    """Parse and validate one decimal port number.

    ``text`` is the specific token being parsed (e.g. one side of a range);
    ``item`` is the original comma-separated item, used only for error
    messages so the user can see the exact offending fragment.
    """
    if not text.isdigit():
        raise PortSelectorError(
            f"invalid port {text!r} in item {item!r}: "
            "ports must be non-negative decimal integers"
        )
    port = int(text)
    if port < MIN_PORT or port > MAX_PORT:
        raise PortSelectorError(
            f"port {port} in item {item!r} is out of range "
            f"({MIN_PORT}-{MAX_PORT})"
        )
    return port


def _expand_range(item: str) -> list[int]:
    """Expand a validated ``start-end`` range item into a list of ports."""
    parts = item.split("-")
    if len(parts) != 2:
        raise PortSelectorError(
            f"malformed range {item!r}: expected exactly one '-' "
            "separating start and end"
        )
    start_text, end_text = (part.strip() for part in parts)
    if not start_text or not end_text:
        raise PortSelectorError(f"malformed range {item!r}: missing start or end")

    start = _parse_single_port(start_text, item=item)
    end = _parse_single_port(end_text, item=item)

    if end < start:
        raise PortSelectorError(
            f"reversed range {item!r}: end ({end}) is before start ({start})"
        )

    size = end - start + 1
    if size > MAX_RANGE_SIZE:
        raise PortSelectorError(
            f"range {item!r} expands to {size} ports, "
            f"which exceeds the safe limit of {MAX_RANGE_SIZE}"
        )

    return list(range(start, end + 1))


def _expand_group(item: str) -> list[int]:
    """Expand a validated ``@group-name`` item using ``PORT_GROUPS``."""
    name = item[1:].strip()
    if not name:
        raise PortSelectorError(f"malformed group reference {item!r}: missing name")
    if name not in PORT_GROUPS:
        known = ", ".join(sorted(PORT_GROUPS)) or "(none defined)"
        raise PortSelectorError(
            f"unknown port group {item!r}: known groups are {known}"
        )

    ports: list[int] = []
    for raw_port in PORT_GROUPS[name]:
        # Group entries come from the trusted catalogue, but they are still
        # revalidated here so a bad catalogue entry can never smuggle an
        # out-of-range port past this parser.
        port = int(raw_port)
        if port < MIN_PORT or port > MAX_PORT:
            raise PortSelectorError(
                f"port group {item!r} contains invalid port {port} "
                f"(outside {MIN_PORT}-{MAX_PORT})"
            )
        ports.append(port)
    return ports


def parse_port_selector(value: str) -> tuple[int, ...]:
    """Parse and validate a comma-separated port selector.

    Parameters
    ----------
    value:
        A selector string such as ``"80,443,8000-8010,@web,@database"``.

    Returns
    -------
    tuple[int, ...]
        Validated, deduplicated ports in first-seen order.

    Raises
    ------
    PortSelectorError
        If ``value`` is empty/whitespace-only, contains an empty item,
        an unknown group, a malformed or reversed range, a non-numeric or
        out-of-bounds port, or a range that expands beyond
        :data:`MAX_RANGE_SIZE`.
    """
    if not isinstance(value, str):
        raise PortSelectorError(f"port selector must be a string, got {type(value).__name__}")

    if not value.strip():
        raise PortSelectorError("port selector must not be empty or whitespace-only")

    seen: dict[int, None] = {}

    for raw_item in value.split(","):
        item = raw_item.strip()
        if not item:
            raise PortSelectorError(
                "port selector contains an empty item "
                "(check for stray or trailing commas)"
            )

        if item.startswith("@"):
            expanded = _expand_group(item)
        elif "-" in item:
            expanded = _expand_range(item)
        else:
            expanded = [_parse_single_port(item, item=item)]

        for port in expanded:
            seen.setdefault(port, None)

    return tuple(seen.keys())

