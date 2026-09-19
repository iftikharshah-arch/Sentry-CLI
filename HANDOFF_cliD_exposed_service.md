# HANDOFF — Prompt 2: exposed_service_scanner

## FILES CREATED
- `app/engine/scanners/exposed_service_scanner.py` (new module, name: `"exposed_service_scanner"`)
- `test_exposed_service_scanner_manual.py` (compact synthetic-data test script, repo root of `backend/`, NOT wired into `tests/` per the round's efficiency rules)

## REGISTRY.PY DIFF (proposed, not applied — Codex applies at integration)
Import, alongside the existing scanner imports:
```python
from app.engine.scanners.exposed_service_scanner import ExposedServiceScanner
```
`MODULE_EXECUTION_ORDER`, appended after `"api_security_scanner"` (or anywhere after `"port_scanner"`, its only real dependency — appending at the end matches this round's stated convention):
```python
    "exposed_service_scanner",
```
`REGISTRY`:
```python
    "exposed_service_scanner": ExposedServiceScanner(),
```

## IMPLEMENTED
- Reads `context.prior_results["port_scanner"].raw_data["open_ports"]` only — never re-scans ports. Clean no-op `ModuleResult` (not an error) if `port_scanner` isn't in `prior_results`, and a separate clean no-op if it is present but none of the 6 relevant ports are open.
- For each of the 6 relevant ports actually reported open by port_scanner (6379 Redis, 27017 MongoDB, 9200 Elasticsearch, 11211 Memcached, 5432 PostgreSQL, 3306 MySQL), one bounded protocol-appropriate zero-auth probe:
  - Redis: `PING\r\n` over a raw socket; `+PONG` with no `NOAUTH` in the reply = unauthenticated.
  - MongoDB: `listDatabases` over OP_MSG (hand-rolled minimal BSON, no pymongo dependency) — **see DEVIATION note below**.
  - Elasticsearch: plain `GET /` over HTTP/1.0; 200 + cluster JSON (`cluster_name`/`tagline`) with no `WWW-Authenticate`/401 = unauthenticated.
  - Memcached: `version\r\n`; any `VERSION ...` reply is itself the finding (no auth concept in the plaintext protocol).
  - PostgreSQL: standard 8-byte `SSLRequest` packet; a single `S`/`N` byte reply confirms a real Postgres listener. Presence-only, no login attempted.
  - MySQL: passive read of the initial protocol-v10 handshake (byte offset 4 == `0x0a`). Presence-only, no login attempted.
- Severity: HIGH (`finding_type="confirmed_misconfiguration"`, `confidence="high"`, `verification_status="confirmed"`) for genuinely unauthenticated Redis/MongoDB/Elasticsearch/Memcached. INFO (`finding_type="informational_observation"`) for PostgreSQL/MySQL reachability — see rationale below.
- `raw_data["service_results"]` records exactly what was sent/received per port (redacted nothing — these are the module's own diagnostic probes, not target-controlled content), plus `relevant_ports_checked` and `dependency_available`.
- `affected_url` populated on every finding as `f"{service}://{host}:{port}"` (e.g. `redis://203.0.113.10:6379`) — there's no established non-HTTP convention elsewhere in the codebase yet (checked: service_scanner.py's own findings leave `affected_url` unset), so this is a new convention introduced here; flagging for the gatekeeper in case a different scheme is preferred codebase-wide.

## DEVIATION FROM PROMPT WORDING — MongoDB check
The prompt's text names `isMaster`/`hello` as the no-auth probe. In real MongoDB wire behavior, `hello`/`isMaster` succeeds during the connection handshake **regardless of whether authentication is enabled** on the deployment — using it as written would produce a false "unauthenticated" finding against every MongoDB instance, protected or not. Instead this module uses `listDatabases` over OP_MSG — the same command `service_scanner.py` already independently established as accurate for this exact purpose (a protected instance returns an `Unauthorized` error doc, an open one returns real database names). Implemented independently in this file, not imported from `service_scanner.py` (this prompt doesn't own that file). Flagging explicitly so this reads as a deliberate correctness fix, not a missed instruction.

## OVERLAP WITH service_scanner.py — for the gatekeeper
`service_scanner.py` already implements its own unauthenticated-Redis (`INFO` command) and unauthenticated-MongoDB (`listDatabases`) checks as part of its broader protocol-identification pass, each producing its own `FindingCandidate` (categories `unauthenticated_redis_access` / `unauthenticated_mongodb_access`, both `severity="critical"`). This module's Redis/MongoDB checks are narrower duplicates of that logic (different category names, `severity="high"` here vs `"critical"` there, `PING` vs `INFO` for Redis). I did not touch `service_scanner.py` (out of scope — this prompt owns only `exposed_service_scanner.py`). Two real overlapping findings will likely fire for the same Redis/MongoDB instance from two different modules with different severities/categories — Codex should decide whether to dedupe at aggregation, drop one module's coverage of these two services, or leave both (they're not literally identical fingerprints, so suppression.py's existing fingerprint-based dedup won't collapse them automatically). Elasticsearch and Memcached are net-new — no overlap there.

## NOT VERIFIED
- No live network access used or required, per the round's rules. All 6 protocol probes were exercised against synthetic/mocked socket and HTTP responses only (see test output below), not real service instances.
- MongoDB response parsing is a substring check (`b"databases" in data and b"Unauthorized" not in data`), not full BSON parsing — same pragmatic approach `service_scanner.py` already uses for the same command; not independently re-verified against a real `mongod`.
- Elasticsearch "looks like ES" detection relies on a few known body markers (`cluster_name`, `tagline`, "You Know, for Search"); a heavily customized or very old/new ES version with a differently-shaped root response could in principle be missed (false negative, not false positive — the module would simply not flag it, not overclaim).

## GATEKEEPER NEEDS
- Does NOT depend on `credentials.py` (Prompt 5's `common_credential_pairs()`) — confirmed not imported anywhere in this file. This module deliberately never attempts a real login with any credential pair, only zero-auth reachability, per the prompt's explicit instruction.
- Registry diff above needs applying.
- Overlap-with-service_scanner note above needs a decision at integration time.

## KNOWN LIMITATIONS / OBSERVATIONS
- PostgreSQL/MySQL findings are informational (`severity="info"`) rather than HIGH, since a successful bare-connect/handshake read for these two protocols does not by itself demonstrate an auth bypass (both require a real credentialed exchange before any data is reachable) — this is a design decision made to avoid overclaiming beyond what was actually observed, consistent with the round's hedged-tone standard. If the gatekeeper wants these two suppressed entirely (pure reachability isn't inherently a misconfiguration) rather than surfaced as info-level, that's a one-line change to the `elif service in ("postgresql", "mysql")` branch in `run()`.
- Only checks the 6 ports named in the prompt; doesn't cover other common exposed services (e.g. CouchDB 5984, RabbitMQ management 15672, etcd 2379) — out of scope for this prompt.
- Memcached's real-world abuse surface also includes UDP amplification (port 11211/udp); this module only probes the TCP port port_scanner reported open, matching the prompt's TCP-only framing — noting for awareness, not implementing (UDP memcached isn't in port_scanner's default scanned-port set either).

## TEST OUTPUT
```
$ python3 test_exposed_service_scanner_manual.py
  OK   redis: +PONG with no NOAUTH -> unauthenticated=True
  OK   redis: NOAUTH error -> unauthenticated=False
  OK   mongo: databases present, no Unauthorized -> unauthenticated=True
  OK   mongo: Unauthorized present -> unauthenticated=False
  OK   elasticsearch: 200 + cluster_name, no auth header -> unauthenticated=True
  OK   elasticsearch: 401 + WWW-Authenticate -> unauthenticated=False
  OK   memcached: VERSION reply -> unauthenticated=True
  OK   postgres: 'S' reply to SSLRequest -> reachable=True
  OK   mysql: protocol-v10 byte at offset 4 -> reachable=True
  OK   mysql: non-v10 byte at offset 4 -> reachable=False
  OK   finding: redis unauthenticated -> severity high, confirmed, affected_url set
  OK   finding: postgres reachable-only -> severity info, not high
  OK   run(): no port_scanner in prior_results -> success, no-op, no findings
  OK   run(): port_scanner present, none of the 6 relevant ports open -> no-op
  OK   run(): end-to-end redis+postgres open -> 1 high + 1 info finding

15 passed, 0 failed
```
