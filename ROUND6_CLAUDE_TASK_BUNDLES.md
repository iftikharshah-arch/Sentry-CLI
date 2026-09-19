# Round 6 — Port Scanning and Service Fingerprinting Task Bundles

## Recommended adjustments before starting

Keep this round limited to port selection, TCP/UDP discovery, and service
fingerprinting. Do **not** add raw SYN scans, Nmap wrappers, exploit payloads,
or new vulnerability classes in this round. Those changes require different
privileges, safety controls, and a separate test plan.

The current scanner already has 34 modules. Its TCP scanner uses two independent
TCP-connect attempts and currently supports `fast`, `standard`, `thorough`, and
`custom` modes. `standard` is ports 1–1000 plus 27017; `thorough` is 1–10000
plus 27017; UDP is opt-in. The goal is to improve coverage and evidence quality
without claiming a service or vulnerability that was not actually observed.

Each Claude should work only on its assigned files, make focused tests, and
return a handoff file. The integration Claude must wait for all nine submissions.

## Rules shared by every Claude

- Read the assigned existing source files before editing. Preserve current public
  contracts, especially `ScanContext`, `ModuleResult`, `raw_data`,
  `context.prior_results`, and scan profiles.
- Do not scan public targets. Use unit tests, mocked sockets, or local fixtures.
- Do not add a dependency unless the assignment explicitly requires it. Do not
  call Nmap or shell out to external security tools.
- Do not use raw packets, privileged sockets, credential guessing, destructive
  protocol commands, or state-changing service requests.
- Never infer a product or version purely from a port number. Evidence must come
  from a successful protocol-specific response or banner.
- Keep TCP connect scanning as the portable default. IPv6 support must not weaken
  SSRF/target validation or bypass `revalidate_before_connect`.
- Keep UDP results honest: no response means `open|filtered`, never confirmed open.
- Add focused tests for new behaviour and retain existing tests.
- Create `HANDOFF_round6_<task>.md` in the backend root. State changed files,
  exact tests run, interface assumptions, limitations, and integration notes.

---

## Claude 1 — Port catalogue and standard-port expansion

**Task name:** `round6_port_catalogue`

**Own only:**

- `app/engine/port_catalog.py` (new)
- `tests/unit/test_port_catalog.py` (new)
- `docs/PORT_SCANNING.md` (new or additive section only)

**Objective:** Create the authoritative, dependency-free catalogue of named TCP
port groups. Do not edit the CLI, profiles, or `port_scanner.py`.

**Required groups:**

- `fast`: preserve the existing 20-port fast list exactly for compatibility.
- `standard-extra`: add high-value ports outside 1–1000, including at minimum
  1521, 2049, 2375, 2376, 3000, 5000, 5001, 5601, 5985, 5986, 6443, 8000,
  8008, 8081, 8088, 8181, 8443, 8888, 9000, 9001, 9090, 9200, 9300, 11211,
  15672, and 50000. Do not include a port unless its common administrative or
  service purpose is documented in code comments or the documentation.
- `web`, `database`, `cloud-admin`, and `high-value`: explicit, deduplicated
  tuples composed from defensible port lists.

Provide immutable tuples or equivalent, a `PORT_GROUPS` mapping, and a small
normalization helper that rejects unknown group names. Port definitions must be
integers in 1–65535, deduplicated, stable in order, and never generated from a
set in output order.

**Tests:** group validity, stable ordering, no duplicates, exact legacy fast
compatibility, and key high-value ports present in the appropriate groups.

**Do not:** change scanning behaviour directly or claim any service mapping is
fingerprinting evidence.

---

## Claude 2 — Safe port-selector parser

**Task name:** `round6_port_selector`

**Own only:**

- `app/engine/port_selection.py` (new)
- `tests/unit/test_port_selection.py` (new)

**Objective:** Implement a pure, dependency-free parser for port expressions.
It will later be used by the CLI and scanner engine. Do not edit CLI files or
`port_scanner.py`.

**Supported input syntax:** comma-separated values such as:

```text
80,443,8000-8010,@web,@database
```

Use `@group-name` for groups from `app.engine.port_catalog.PORT_GROUPS`. Return
an ordered, deduplicated tuple/list of validated integer ports.

**Requirements:**

- Accept individual ports, inclusive ranges, and named groups.
- Reject empty elements, malformed ranges, reversed ranges, unknown groups,
  non-numeric values, port 0, ports above 65535, and ranges above a documented
  maximum expansion size.
- Preserve first-seen order while removing duplicates.
- Provide a clear custom exception whose message is safe to show in CLI output.
- Do not silently turn invalid input into a wider or different scan.

**Tests:** valid mixed syntax, duplicate removal, malformed input, boundaries,
unknown groups, range size limits, and stable order.

**Integration contract:** expose one small documented function and exception,
for example `parse_port_selector(value: str) -> tuple[int, ...]`. The integrator
may adapt the exact name only if needed to match local conventions.

---

## Claude 3 — CLI and configuration plumbing for port selection

**Task name:** `round6_cli_port_options`

**Own only:**

- `app/cli/main.py`
- relevant CLI config helper files only when required
- `tests/unit/cli/test_port_options.py` (new)

**Objective:** Add a safe user-facing way to request the selector parser from
Claude 2. Preserve all existing profile behaviour when no new option is passed.

**Desired interface:**

```text
vulnscan scan target --ports "80,443,@web,@database"
```

Pass the resolved explicit list into existing `scan_options` for `port_scanner`.
If `--ports` is present, it overrides only the port list, not the rest of the
selected profile. Invalid syntax must display a concise usage error and exit with
the existing usage-error convention.

Also add a read-only command or option that lists named groups and their ports,
for example:

```text
vulnscan port-groups
```

**Requirements:**

- Do not change the default `safe`, `standard`, `network`, `ci`, or `full`
  profile selection when `--ports` is omitted.
- Do not accept shell command syntax, file paths, or arbitrary strings as ports.
- Do not modify scanner networking code.

**Tests:** legacy invocation unchanged; valid `--ports`; invalid selector;
profile plus `--ports`; group-list output.

---

## Claude 4 — IPv6-safe UDP transport helper

**Task name:** `round6_udp_ipv6_transport`

**Own only:**

- `app/engine/scanners/udp_transport.py` (new)
- `tests/unit/test_udp_transport.py` (new)

**Objective:** Build a small transport helper that allows the port scanner to
perform UDP probing correctly for IPv4 and IPv6 addresses. Do not edit
`port_scanner.py`.

**Requirements:**

- Select `AF_INET` or `AF_INET6` from a validated literal IP address.
- Use the correct IPv6 destination tuple `(address, port, 0, 0)`.
- Return only normalized outcomes: `open`, `closed`, `open|filtered`.
- Preserve the existing rule: a received valid response can support `open`; a
  timeout is only `open|filtered`; ICMP/refusal maps to `closed` when observable.
- Ensure all sockets close in `finally` blocks.
- Provide an injectable socket factory or equivalent so tests do not use the
  network.
- Do not resolve hostnames or bypass the scanner’s existing target validation.

**Tests:** IPv4 tuple/family, IPv6 tuple/family, response, timeout, refusal,
socket closure, invalid address rejection.

---

## Claude 5 — Protocol-aware UDP probe catalogue

**Task name:** `round6_udp_probe_catalogue`

**Own only:**

- `app/engine/scanners/udp_probes.py` (new)
- `tests/unit/test_udp_probes.py` (new)

**Objective:** Replace the current tiny inline UDP payload selection with a
tested catalogue of safe, protocol-aware probes. Do not edit `port_scanner.py`
or socket code.

**Initial supported ports:** DNS 53, TFTP 69, NTP 123, SNMP 161, IKE 500,
SSDP 1900, and mDNS 5353.

**Safety requirements:**

- DNS: minimal harmless query.
- NTP: standard client request.
- SSDP: use a short discovery request only; never send state-changing commands.
- mDNS: harmless local-service query.
- SNMP: do not perform community-string guessing. If a probe is included, use
  only a single documented default read-only discovery request and mark its
  evidence limitations clearly; alternatively return no payload for 161 and
  document why.
- TFTP/IKE: do not upload, authenticate, delete, or change configuration.
- Unknown UDP ports receive an empty datagram.

Expose `payload_for_udp_port(port) -> bytes` and optional probe metadata. Keep
payloads small and deterministic.

**Tests:** exact payload choice, non-empty safe probes where supported, empty
unknown-port behaviour, deterministic output, no secrets or random network data.

---

## Claude 6 — Fingerprint data model and evidence contract

**Task name:** `round6_fingerprint_model`

**Own only:**

- `app/engine/scanners/service_fingerprint.py` (new)
- `tests/unit/test_service_fingerprint.py` (new)
- additive section in `docs/PORT_SCANNING.md`

**Objective:** Define reusable models and validation helpers for service
fingerprints. Do not edit `service_scanner.py` or scanner registry.

**Required fields:**

- transport and port
- detected service/product
- optional version
- evidence type (`banner`, `protocol_response`, `tls_certificate`, `http_header`)
- sanitized evidence snippet with a strict maximum length
- confidence (`high`, `medium`, `low`)
- optional CPE candidate only when product/version evidence warrants it

**Rules:**

- A port number alone must never create a product/version fingerprint.
- No credentials, cookies, Authorization headers, or full unbounded server
  responses may be stored in evidence.
- The model must be serializable to existing scanner `raw_data` structures.
- Product/version normalization must be conservative; unknown must remain unknown.

**Tests:** valid fingerprints, rejection/sanitization of unsafe evidence,
version-absent fingerprints, serialization, and prevention of port-only claims.

---

## Claude 7 — Safe protocol probes for common TCP services

**Task name:** `round6_tcp_service_probes`

**Own only:**

- `app/engine/scanners/tcp_service_probes.py` (new)
- `tests/unit/test_tcp_service_probes.py` (new)

**Objective:** Build isolated, testable, non-destructive protocol probes for
services already partly handled by `service_scanner.py`. Do not edit
`service_scanner.py` yet.

**Scope:** SSH, FTP, SMTP, POP3, IMAP, Redis, MySQL, PostgreSQL, Memcached,
Elasticsearch, and MongoDB.

**Requirements:**

- A probe must be bounded by timeout and response size.
- Probe only read-only/native handshake or capability/version information.
- No password attempts, no database writes, no `CONFIG SET`, no destructive
  Redis/MongoDB/Elasticsearch command, and no shell execution.
- Return a neutral “no fingerprint” result on unsupported or malformed data.
- Parse product/version only from actual protocol evidence.
- Use injectable reader/writer or a mocked transport interface for unit tests.

**Tests:** representative valid banner/response parsing, malformed response,
timeout/no-data behaviour, size cap, and proof that no write command is emitted.

**Integration contract:** return the Claude 6 fingerprint model or a documented
adapter-compatible mapping.

---

## Claude 8 — HTTP and TLS service fingerprint helpers

**Task name:** `round6_http_tls_fingerprints`

**Own only:**

- `app/engine/scanners/http_tls_fingerprints.py` (new)
- `tests/unit/test_http_tls_fingerprints.py` (new)

**Objective:** Add reusable, safe service fingerprint helpers for HTTP and TLS.
Do not edit `service_scanner.py`, the crawler, or the TLS scanner.

**Scope:**

- HTTP `HEAD` with a minimal fallback to `GET /` only where needed.
- Parse status line, `Server`, bounded `X-Powered-By`, and a short HTML title.
- TLS handshake metadata: negotiated protocol, ALPN, certificate subject/SAN
  summary, issuer summary, and expiry date.
- Support SNI without assuming a public DNS name is always available.

**Requirements:**

- Follow no redirects in this fingerprint helper.
- Do not store Set-Cookie, Authorization, query-string secrets, or response
  bodies beyond the tightly capped title extraction.
- Never claim an application product/version without response evidence.
- Keep this helper separate from vulnerability assessment; it only fingerprints.

**Tests:** header parsing, redaction, title cap, no redirects, TLS metadata
normalization, and malformed/empty responses.

---

## Claude 9 — Port scanner and service scanner adoption

**Task name:** `round6_scanner_adoption`

**Own only:**

- `app/engine/scanners/port_scanner.py`
- `app/engine/scanners/service_scanner.py`
- `tests/unit/test_port_scanner.py` (modify/add)
- `tests/unit/test_service_scanner.py` (modify/add)

**Objective:** Integrate the support modules from Claudes 1, 2, and 4–8 into
the two existing scanner modules. Do not edit CLI files, profiles, registry,
or unrelated scanners.

**Port scanner requirements:**

- Preserve existing `fast`, `standard`, `thorough`, and `custom` behaviour
  unless an explicit resolved port-selection list is present in `scan_options`.
- Update standard mode to include Claude 1’s `standard-extra` ports while
  retaining ports 1–1000 and 27017.
- Use the IPv6-aware UDP helper and UDP probe catalogue.
- Retain two independent TCP checks and existing honest state classification.
- Include the final scanned TCP and UDP port lists in `raw_data`.

**Service scanner requirements:**

- Continue consuming only confirmed open ports from `prior_results`.
- Adopt fingerprint helpers only where they provide real protocol evidence.
- Preserve existing downstream `detected_technologies` / CVE-correlation
  compatibility; add fields rather than replacing fields.
- Bound reads and sanitize evidence before placing it in raw results.
- Never turn a guessed service label from a port number into a product/version.

**Tests:** standard mode includes key high-value ports; selector override works
when supplied; IPv6 UDP helper path is used; service fingerprints are evidence
based; existing downstream fields remain present.

**Important:** This task depends on the other modules. If their interfaces differ,
document the mismatch in the handoff rather than redesigning their files.

---

## Claude 10 — Integrator and gatekeeper

**Task name:** `round6_integration`

**Do not start implementation until all nine implementer submissions and their
`HANDOFF_round6_*.md` files are available.**

**Objective:** Integrate the nine submissions into the canonical project. Do
not independently recreate a missing implementation unless it is a trivial
adapter required to resolve a documented interface mismatch.

**Integration responsibilities:**

1. Read all handoffs and inspect every changed file.
2. Verify the port-selection contract reaches `scan_options` and is consumed by
   `port_scanner` without altering legacy profile behaviour.
3. Ensure `standard` scans 1–1000, 27017, and the approved `standard-extra`
   ports; preserve `fast` compatibility; preserve `thorough` semantics.
4. Ensure IPv4 and IPv6 UDP paths use validated resolved IP addresses and do
   not resolve hostnames or bypass target validation.
5. Ensure all fingerprint claims have protocol/banner/TLS/HTTP evidence and
   that service guesses from port numbers remain labels only.
6. Confirm no probe sends credentials, writes data, follows unsafe redirects,
   or stores secrets/unbounded response data.
7. Reconcile duplicate helper names, imports, and `raw_data` shapes with the
   existing service scanner and CVE correlation module.
8. Update scan-profile descriptions and CLI help only when behaviour changed.

**Required verification:**

```text
python -m compileall -q app tests
python -m pytest -p no:cacheprovider tests/unit/test_port_catalog.py tests/unit/test_port_selection.py tests/unit/test_udp_transport.py tests/unit/test_udp_probes.py tests/unit/test_service_fingerprint.py tests/unit/test_tcp_service_probes.py tests/unit/test_http_tls_fingerprints.py tests/unit/test_port_scanner.py tests/unit/test_service_scanner.py -q
python -m app.cli.main port-groups
python -m app.cli.main scan --help
```

Run only local/mocked tests; do not scan public targets. If an assigned test
does not exist because an implementer did not deliver it, report that precisely.

Create `HANDOFF_round6_integration.md` listing accepted work, conflicts fixed,
tests, compatibility decisions, deferred items, and any remaining risk.
