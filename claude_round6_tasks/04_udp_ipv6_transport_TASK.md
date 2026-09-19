# Task 04 — IPv4/IPv6-Safe UDP Transport

## Your ownership boundary

You may create or edit only:

- `app/engine/scanners/udp_transport.py` (new)
- `tests/unit/test_udp_transport.py` (new)
- `HANDOFF_round6_udp_ipv6_transport.md` (new)

Do not edit `port_scanner.py`, target validation, DNS resolution, settings, or
other scanner modules.

## Existing context

UDP scanning is opt-in. The present implementation creates an IPv4 UDP socket,
which is not correct for validated IPv6 target addresses. The port scanner already
validates and revalidates targets before connecting; your helper must never resolve
hostnames or bypass that security path.

## Required work

Build a small injectable transport helper that accepts a validated literal IP,
port, payload, timeout, and optional socket factory. Select `AF_INET` or
`AF_INET6` from the address. For IPv6 use the correct destination tuple:

```python
(address, port, 0, 0)
```

Return only normalized outcomes: `open`, `closed`, or `open|filtered`.

- A valid response supports `open`.
- Timeout means `open|filtered`.
- Observable connection refusal/ICMP refusal maps to `closed`.
- Always close the socket in a `finally` block.

## Non-negotiable quality rules

- Do not call DNS, use hostnames, or add raw-packet scanning.
- Do not claim that a timeout proves a port is open.
- Do not use privileged sockets or dependencies.
- Keep response handling bounded.

## Tests to add and run

Use fake sockets only. Test IPv4 family/destination, IPv6 family/destination,
response, timeout, refusal, invalid literal rejection, and socket closure.

Run:

```text
python -m pytest -p no:cacheprovider tests/unit/test_udp_transport.py -q
```

## Handoff

Create `HANDOFF_round6_udp_ipv6_transport.md` with API contract, changed files,
test result, IPv6 behavior, and integration notes for Task 09.
