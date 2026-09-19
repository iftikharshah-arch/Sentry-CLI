# Round 6 Submission Audit — No Integration Performed

Date: 2026-09-12

## Scope and handling

This is an audit of the submitted archives only. All archives were inspected and
extracted into an isolated temporary directory. No submitted source file was
copied into, merged with, or otherwise applied to the canonical project.

The archives contained no absolute paths or `..` traversal entries.

## Verification performed against the submitted Phase 2 snapshot

- `python -m compileall -q app tests`: passed.
- Port catalogue, selector, CLI options, UDP transport, and UDP probe tests:
  **160 passed**.
- Fingerprint model, TCP probes, port scanner, and service scanner tests:
  **125 passed, 1 skipped**. The skip is an IPv6-loopback environment check.
- HTTP/TLS fingerprint tests: **52 passed, 3 failed**. All three failures are
  caused by a test-time `openssl` executable dependency that is not present on
  this Windows environment; see Finding A4.
- `python -m app.cli.main port-groups`: passed and printed the expected groups.
- `python -m app.cli.main scan --help`: passed and displayed `--ports`.
- Invalid selector `80,,443`: failed safely with a concise parser error and no
  network scan.
- Bandit high-severity scan of the Phase 2 snapshot: no findings.

## Acceptance summary

| Area | Status | Audit result |
|---|---|---|
| Task 01 — port catalogue | Conditional accept | Correct groups and tests; suitable after integration review. |
| Task 02 — selector parser | Conditional accept | Correct parser behavior; imports match Task 01 in Phase 2. |
| Task 03 — CLI options | Conditional accept | Works in Phase 2, but interface naming must be unified. |
| Task 04 — IPv6 UDP transport | Conditional accept | Literal-IP-only, IPv4/IPv6 family selection and close behavior are sound. |
| Task 05 — UDP probes | Needs a reporting fix | Safe payload posture, but empty probes are currently labelled incorrectly downstream. |
| Task 06 — fingerprint model | Needs validation fix | Accepts port `0`, which is not a valid scan destination. |
| Task 07 — TCP probes | Needs adoption/redaction review | Bounded helpers exist, but they are not integrated into service scanning. |
| Task 08 — HTTP/TLS helpers | Needs rework | Duplicate fingerprint model, no submitted handoff, and three portable-test failures. |
| Task 09 — scanner adoption | Incomplete | Port integration is partial; Tasks 06–08 are not adopted by `service_scanner`. |
| Task 10 — integration | Not acceptable yet | No `HANDOFF_round6_integration.md`; Phase 2 notes explicitly defer final verification and service adoption. |

## Findings that must be resolved before integration

### A1 — Two conflicting explicit-port contracts

Severity: high integration risk.

The CLI submission sends parsed ports through:

```python
{"port_scan_mode": "custom", "custom_ports": parsed_ports}
```

The submitted port scanner also contains a second, unpopulated interface:

```python
scan_options["resolved_ports"]
```

Both can work, but maintaining two contracts causes dead code, contradictory
handoff documentation, and future incompatibility. Choose one authoritative
contract before merging. The recommended choice is `port_scan_mode="custom"`
plus `custom_ports`, because that is the existing scanner interface and the
actual CLI already uses it. Remove or fully wire `resolved_ports`, update tests,
and document only the retained form.

### A2 — UDP probe metadata can claim a protocol-specific probe when none was sent

Severity: high report-accuracy risk.

Task 05 intentionally returns an empty payload for TFTP/69, SNMP/161, and
IKE/500 because no safe stateless probe is available. This is good safety
behavior. However, the submitted `port_scanner.py` marks every port returned by
`known_udp_ports()` as:

```python
"probe": "protocol_specific"
```

That inaccurately describes those three zero-length datagrams. Use probe
metadata or `payload_for_udp_port(port)` to emit `empty_datagram` whenever the
selected payload is empty. Include the protocol/probe type as separate metadata
only when it is accurate.

### A3 — Service fingerprint model accepts port 0

Severity: medium data-quality risk.

`ServiceFingerprint._validate_port()` accepts `0 <= port <= 65535`. Port zero
is not a valid service destination and conflicts with the scanner/parser range
of 1–65535. Require `1 <= port <= 65535` while retaining the existing rejection
of boolean values. Add a regression test.

### A4 — HTTP/TLS fingerprint tests depend on undeclared external OpenSSL

Severity: high release-gate risk.

Three tests fail when the `openssl` executable is unavailable:

- `test_full_metadata_normalization_with_sni`
- `test_ip_target_sends_no_sni`
- `test_no_sni_hostname_supplied`

The project does not declare OpenSSL CLI as a test dependency. Replace runtime
certificate generation with a checked-in, harmless test-only PEM certificate and
key fixture, or skip explicitly when OpenSSL is unavailable. A static fixture is
preferred because it preserves real TLS integration coverage on Windows, Linux,
and CI without an external executable.

### A5 — Task 08 duplicates Task 06’s `ServiceFingerprint` contract

Severity: high design/integration risk.

Task 06 defines `app.engine.scanners.service_fingerprint.ServiceFingerprint` as
the evidence model. Task 08 independently defines another `ServiceFingerprint`
class with unrelated HTTP/TLS nested fields. This creates ambiguous imports and
incompatible report shapes. Task 08 must either import Task 06’s model or expose
an explicitly named adapter, for example `HttpTlsFingerprintResult`, that
constructs Task 06 fingerprints only when genuine header/TLS evidence exists.

### A6 — Tasks 06–08 are not adopted by `service_scanner`

Severity: high functional-completeness risk.

The Phase 2 notes explicitly state that service-scanner adoption was deferred.
The submitted `service_scanner.py` does not import or use the new fingerprint
model, TCP service probes, or HTTP/TLS helpers. This fails the Round 6 adoption
goal: the helpers exist but do not improve actual scans. Before final integration,
make a small, evidence-preserving adoption plan that:

- consumes only confirmed-open ports;
- uses the new helpers where they replace existing duplicate protocol logic;
- keeps existing `detected_technologies` fields unchanged;
- adds fingerprints as an additive `raw_data` field;
- sanitizes Task 07 evidence using Task 06 before persistence.

### A7 — The supplied integration work is partial, not final

Severity: release-gate blocker.

`round6_integration_phase2.zip` contains `PHASE2_NOTES.md`, which explicitly
defers final verification and creation of `HANDOFF_round6_integration.md`.
The required integration handoff was not supplied. Treat both phase archives as
review/reference snapshots only. Do not merge either full-project archive as a
whole: doing so can overwrite later canonical changes unrelated to Round 6.

## Additional observations

- The catalogue, selector, CLI behavior, and IPv4/IPv6 UDP transport have a
  solid base and their focused tests pass in the isolated Phase 2 snapshot.
- The new helper modules use bounded reads and avoid raw packets, credential
  guessing, and write/configuration actions in the reviewed code paths.
- Task 08 did not include the required `HANDOFF_round6_http_tls_fingerprints.md`.
- The task-09 `resolved_ports` implementation sanitizes invalid supplied values
  by silently dropping them. The CLI parser is fail-closed, but the final
  authoritative scanner contract should also reject invalid internal input rather
  than silently changing the requested scan scope.
- The full Phase 2 snapshot is a useful audit target, but it is not proof that
  all individual archive versions match it. Integration must select explicit
  accepted files after the findings above are corrected.

## Required next state before integration begins

1. Correct A1–A6 in the responsible submissions.
2. Obtain a Task 08 handoff and a final Task 10 integration handoff.
3. Submit patch-level files/handoffs rather than another full-project ZIP where
   possible.
4. Re-run the focused gatekeeper suite with zero failures, then perform the
   integration in the canonical workspace.
