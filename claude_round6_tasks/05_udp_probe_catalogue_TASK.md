# Task 05 — Protocol-Aware UDP Probe Catalogue

## Your ownership boundary

You may create or edit only:

- `app/engine/scanners/udp_probes.py` (new)
- `tests/unit/test_udp_probes.py` (new)
- `HANDOFF_round6_udp_probe_catalogue.md` (new)

Do not edit `port_scanner.py`, UDP socket code, settings, profiles, or any other
scanner module.

## Existing context

UDP scanning is optional and must remain low-impact. The eventual scanner will
request a payload and probe metadata from this module before using Task 04’s
validated IPv4/IPv6 UDP transport helper.

## Required work

Create a deterministic, dependency-free UDP probe catalogue with at least these
ports: DNS 53, TFTP 69, NTP 123, SNMP 161, IKE 500, SSDP 1900, and mDNS 5353.
Expose a public function equivalent to:

```python
payload_for_udp_port(port: int) -> bytes
```

You may expose small metadata describing protocol and probe type. Unknown ports
must return an empty datagram.

## Safety rules for payloads

- DNS: a minimal harmless query.
- NTP: a normal client request.
- SSDP: a compact discovery query only; no state-changing command.
- mDNS: a harmless local-service query only.
- SNMP: do **not** guess or iterate community strings. Prefer an empty payload
  with documented limitations unless a single clearly defensible non-credential
  discovery payload is available and can be justified in documentation.
- TFTP and IKE: no upload, authentication, deletion, configuration, or data
  modification action.
- Keep all payloads small, fixed, deterministic, and free of user secrets.

## Tests to add and run

Test exact payload selection, deterministic output, unknown-port empty output,
small payload sizes, and absence of random/credential material. No network tests.

Run:

```text
python -m pytest -p no:cacheprovider tests/unit/test_udp_probes.py -q
```

## Handoff

Create `HANDOFF_round6_udp_probe_catalogue.md` with changed files, tests/results,
each probe’s safety rationale, deliberately unsupported behavior, and the exact
public API for Task 09.
