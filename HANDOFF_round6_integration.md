# Round 6 Integration Handoff

Date: 2026-09-12

## Status

Round 6 is integrated into the canonical `backend` source tree. The submitted archives were used as inputs; the project was not replaced wholesale and no live/public target was scanned.

## Integrated capabilities

- Curated port catalogue and named groups: `@fast`, `@standard-extra`, `@web`, `@database`, `@cloud-admin`, and `@high-value`.
- Strict selector support for individual ports, ranges, and named groups.
- `scan --ports` and `port-groups` CLI integration.
- Fast, standard, thorough, and custom port-plan integration using one canonical `custom_ports` contract.
- Expanded standard/high-value TCP coverage.
- IPv4/IPv6-safe UDP transport and deterministic UDP probe catalogue.
- Evidence-based service fingerprint model with redaction, evidence bounds, confidence, and conservative CPE handling.
- Bounded TCP probes for SSH, FTP, SMTP, POP3, IMAP, Redis, MySQL, PostgreSQL, Memcached, Elasticsearch, and MongoDB.
- Bounded HTTP and TLS metadata fingerprint helpers, including IPv6-literal URL handling.
- Service scanner adoption of the new TCP, HTTP, TLS, and fingerprint contracts.
- Additive `service_fingerprints` raw-data output; the existing `services` and `detected_technologies` contracts remain intact.
- Port scanning documentation and focused unit tests.

## Integration decisions and fixes

- Removed the competing/dead `resolved_ports` idea. CLI selection writes `scan_options.custom_ports`, which is the only custom-port contract consumed by `port_scanner`.
- UDP result metadata now reports `protocol_specific` only when a real payload is sent; otherwise it reports `empty_datagram`.
- `ServiceFingerprint.port` is restricted to the valid range 1-65535.
- Task 8's local combined adapter is named `HttpTlsFingerprintResult`, avoiding collision with the canonical Task 6 `ServiceFingerprint` model.
- Only confirmed ports from `prior_results["port_scanner"].raw_data["open_ports"]` are consumed. Malformed entries, booleans, out-of-range values, and duplicates are rejected defensively.
- Product/version claims are created only from actual banner, protocol, HTTP-header, or TLS evidence. A port-number label alone remains unverified and cannot become CVE/CPE evidence.
- Persisted evidence is control-character stripped, secret-redacted, and length-bounded.
- HTTP URLs correctly bracket literal IPv6 addresses.
- The submitted tests were updated only where the resolved Task 6/Task 8 model name required it.

## Verification

- `python -m compileall -q app`: passed.
- Round 6 focused tests plus existing port/service scanner tests: **310 passed, 3 skipped**.
- The three skips are real loopback TLS-certificate tests whose fixture uses the external `openssl` executable. OpenSSL is unavailable in this Windows execution environment; the tests run normally on Kali/Linux with OpenSSL installed.
- Bandit scan of the integrated application: passed with no reported high-severity issue.
- CLI smoke checks passed for `port-groups`, `scan --help`, and invalid named-group rejection.

## Files of interest

- `app/engine/port_catalog.py`
- `app/engine/port_selection.py`
- `app/engine/scanners/port_scanner.py`
- `app/engine/scanners/udp_transport.py`
- `app/engine/scanners/udp_probes.py`
- `app/engine/scanners/service_fingerprint.py`
- `app/engine/scanners/tcp_service_probes.py`
- `app/engine/scanners/http_tls_fingerprints.py`
- `app/engine/scanners/service_scanner.py`
- `app/cli/main.py`
- `docs/PORT_SCANNING.md`

## Remaining validation

Run the three TLS fixture tests on the intended Kali/Linux environment with OpenSSL installed. Broader manual and authorized-target validation remains with the project owner, as requested.
