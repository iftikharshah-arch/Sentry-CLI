# Task 10 — Round 6 Integration and Gatekeeper

## Start condition

Do not start implementation until you have the canonical project plus all nine
implementer submissions and these handoffs:

```text
HANDOFF_round6_port_catalogue.md
HANDOFF_round6_port_selector.md
HANDOFF_round6_cli_port_options.md
HANDOFF_round6_udp_ipv6_transport.md
HANDOFF_round6_udp_probe_catalogue.md
HANDOFF_round6_fingerprint_model.md
HANDOFF_round6_tcp_service_probes.md
HANDOFF_round6_http_tls_fingerprints.md
HANDOFF_round6_scanner_adoption.md
```

## Your ownership boundary

You own integration changes needed to reconcile documented conflicts only. Do not
independently recreate a missing assignment or redesign the scanner. Preserve
unrelated user changes.

## Integration checklist

1. Read all handoffs and inspect changed files before editing.
2. Reconcile only genuine interface conflicts between the catalogue, selector,
   CLI, UDP helpers, fingerprints, and scanner adoption.
3. Confirm a selector reaches `scan_options` and `port_scanner` uses it without
   changing legacy behavior when it is absent.
4. Confirm standard mode covers 1–1000, 27017, and the approved extra ports;
   fast remains exactly compatible; thorough remains 1–10000 plus 27017 unless a
   clearly documented approved change is required.
5. Confirm all UDP IPv4/IPv6 operations take validated literal IPs and do not
   perform hostname resolution or bypass `revalidate_before_connect`.
6. Confirm timeouts are never reported as confirmed UDP open ports.
7. Confirm fingerprints require actual protocol/banner/TLS/HTTP evidence and
   cannot originate solely from a port number.
8. Confirm evidence is bounded and redacted; no helper uses credentials,
   configuration writes, destructive commands, raw sockets, or external tools.
9. Preserve `raw_data["open_ports"]`, service-scanner technology fields, and CVE
   correlation compatibility.
10. Update help/profile/documentation only to reflect implemented behavior.

## Required verification

Run locally/mocked only:

```text
python -m compileall -q app tests
python -m pytest -p no:cacheprovider tests/unit/test_port_catalog.py tests/unit/test_port_selection.py tests/unit/cli/test_port_options.py tests/unit/test_udp_transport.py tests/unit/test_udp_probes.py tests/unit/test_service_fingerprint.py tests/unit/test_tcp_service_probes.py tests/unit/test_http_tls_fingerprints.py tests/unit/test_port_scanner.py tests/unit/test_service_scanner.py -q
python -m app.cli.main port-groups
python -m app.cli.main scan --help
```

Do not scan public systems. If a requested test is missing, a dependency is
absent, or a command fails, report the exact condition; do not hide it.

## Handoff

Create `HANDOFF_round6_integration.md` including accepted submissions, changed
files, conflicts and their resolution, exact verification results, compatibility
decisions, deferred work, and remaining risks.
