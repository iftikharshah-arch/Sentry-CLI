# Task 02 — Safe Port-Selector Parser

## Your ownership boundary

You may create or edit only:

- `app/engine/port_selection.py` (new)
- `tests/unit/test_port_selection.py` (new)
- `HANDOFF_round6_port_selector.md` (new)

Do not edit CLI files, scanner modules, scan profiles, settings, or the port
catalogue file owned by Task 01.

## Existing context

Task 01 supplies `app.engine.port_catalog.PORT_GROUPS`. The eventual CLI must
support an explicit safe selector such as:

```text
80,443,8000-8010,@web,@database
```

This task is pure parsing and validation only. It must not open sockets or invoke
a scan.

## Required work

Expose a documented function equivalent to:

```python
parse_port_selector(value: str) -> tuple[int, ...]
```

Support comma-separated individual ports, inclusive numeric ranges, and group
references of the form `@group-name`. Expand groups from `PORT_GROUPS`, remove
duplicates while retaining the first-seen order, and return only validated ports.

Create a specific exception type suitable for concise CLI usage errors.

Reject empty items, whitespace-only input, malformed ranges, reversed ranges,
unknown groups, non-numeric ports, port 0, ports above 65535, and a range whose
expansion exceeds a clearly documented safe limit. Never silently widen, narrow,
or reinterpret invalid input.

## Non-negotiable quality rules

- No dependencies beyond the existing standard library/project imports.
- No shell parsing, path parsing, file reads, or network access.
- Order must be deterministic.
- Do not modify the catalogue API; adapt to it after reading Task 01's code.

## Tests to add and run

Test mixed valid syntax, group expansion, first-seen deduplication, boundary
ports, malformed selectors, unknown groups, invalid ranges, and range-size limits.

Run only:

```text
python -m pytest -p no:cacheprovider tests/unit/test_port_selection.py -q
```

## Handoff

Create `HANDOFF_round6_port_selector.md` with changed files, exact tests/results,
public parser API, exception API, maximum range policy, and integration notes.
