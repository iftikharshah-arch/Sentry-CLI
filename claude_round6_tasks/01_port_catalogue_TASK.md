# Task 01 — Port Catalogue and Standard-Port Coverage

## Your ownership boundary

You may create or edit only:

- `app/engine/port_catalog.py` (new)
- `tests/unit/test_port_catalog.py` (new)
- `docs/PORT_SCANNING.md` (new, or only additive edits if it already exists)
- `HANDOFF_round6_port_catalogue.md` (new)

Do not edit the CLI, scan profiles, `port_scanner.py`, `service_scanner.py`, the
scanner registry, settings, or files owned by another task.

## Existing context

The scanner currently has `fast`, `standard`, `thorough`, and `custom` TCP modes.
Fast uses a fixed legacy list. Standard scans TCP ports 1–1000 plus 27017.
Thorough scans 1–10000 plus 27017. This task creates a reusable data catalogue;
it must not alter live scan behaviour itself.

## Required work

Create a dependency-free port catalogue with immutable ordered tuples and a
`PORT_GROUPS` mapping. Define these named groups:

- `fast`: exactly preserve the existing fast-mode 20-port list.
- `standard-extra`: ports outside 1–1000 that standard scanning should add:
  `1521, 2049, 2375, 2376, 3000, 5000, 5001, 5601, 5985, 5986, 6443, 8000,
  8008, 8081, 8088, 8181, 8443, 8888, 9000, 9001, 9090, 9200, 9300, 11211,
  15672, 50000`.
- `web`, `database`, `cloud-admin`, and `high-value`: explicit, defensible,
  deduplicated subsets. Document the ordinary service/admin rationale of each
  included port in the documentation.

Provide a small helper that normalizes and validates a group name and rejects
unknown names. Preserve port order; never use unordered set iteration for output.

## Non-negotiable quality rules

- Every port must be an integer from 1 through 65535.
- A group is a scan-selection convenience only. It is not evidence that a service
  is actually running on that port.
- Do not add package dependencies or networking code.
- Do not perform a live scan.

## Tests to add and run

Test all ports are valid, each group is stable and duplicate-free, `fast` matches
the legacy list exactly, unknown groups are rejected, and key extra ports are in
the correct groups.

Run only:

```text
python -m pytest -p no:cacheprovider tests/unit/test_port_catalog.py -q
```

## Handoff

Create `HANDOFF_round6_port_catalogue.md` stating changed files, tests and exact
result, exported API, port-rationale source/documentation, and integration notes.
