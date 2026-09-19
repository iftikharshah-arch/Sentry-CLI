# Task 09 — Port Scanner and Service Scanner Adoption

## Your ownership boundary

You may create or edit only:

- `app/engine/scanners/port_scanner.py`
- `app/engine/scanners/service_scanner.py`
- `tests/unit/test_port_scanner.py` (modify or add)
- `tests/unit/test_service_scanner.py` (modify or add)
- `HANDOFF_round6_scanner_adoption.md` (new)

Do not edit the CLI, scan profiles, settings, registry, catalogue/parser/helper
modules owned by Tasks 01–08, or unrelated scanners.

## Existing context

`port_scanner.py` currently performs two independent TCP-connect attempts and
only exposes confirmed open ports in `raw_data["open_ports"]`. `service_scanner.py`
consumes those confirmed open ports from `context.prior_results`. Preserve both
contracts. Tasks 01–08 supply support modules; read their handoffs/code before
adopting them. If a support interface is incomplete, document it rather than
rewriting its owner’s files.

## Required port-scanner changes

- Preserve legacy behavior for `fast`, `standard`, `thorough`, and `custom`
  modes when no explicit resolved port list is supplied in `scan_options`.
- Standard mode must scan ports 1–1000, 27017, and Task 01’s `standard-extra`
  ports, deterministically deduplicated.
- If the CLI supplies an explicit resolved port list, use that list only for TCP
  selection; preserve profile module selection, rate limits, and timeout policy.
- Use Task 04’s validated IPv4/IPv6 UDP helper and Task 05’s payload catalogue.
- Keep two independent TCP checks and the existing honest states. A UDP timeout
  must remain `open|filtered`.
- Keep final TCP and UDP port lists in raw data for report reproducibility.

## Required service-scanner changes

- Consume only confirmed open ports from `prior_results`.
- Adopt Tasks 06–08 only where genuine protocol/banner/TLS/HTTP evidence exists.
- Preserve the existing downstream technology and CVE-correlation fields; add
  fields rather than replacing or renaming fields.
- Bound all reads and sanitize evidence before persistence.
- A service guessed from a port may be shown only as an unconfirmed label; it
  cannot produce a product/version/CPE claim.

## Tests to add and run

Test standard inclusion of key extra ports, explicit selector override, retained
legacy behavior, IPv6 UDP helper use, only confirmed TCP opens being consumed,
evidence-based fingerprinting, and preservation of existing technology fields.

Run only focused scanner tests and directly affected existing tests.

## Handoff

Create `HANDOFF_round6_scanner_adoption.md` listing changed files, tests/results,
all adopted helper APIs, raw-data compatibility choices, unsupported interfaces,
and integration risks.
