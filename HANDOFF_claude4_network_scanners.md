# HANDOFF: Claude #4 -- Network/Transport Scanner Accuracy
## Scope: dns_scanner.py, port_scanner.py, service_scanner.py, tls_scanner.py

## 0. Tier check

**TIER 1 confirmed.** Real network egress (loopback + outbound to allowed
domains), root in this sandbox, and all runtime deps installable.

One packaging issue found and worked around, not fixed (outside this
task's file ownership): `pip install -e .[cli]` fails at the repo root
because `app/`, `docker/`, `database/`, and `configuration/` are all
discovered as top-level packages under a flat-layout setuptools config
-- a `pyproject.toml` packaging bug, unrelated to scanner logic. Worked
around with `PYTHONPATH=<repo>/backend` for every test run below rather
than an editable install. **Flagging for whoever owns `pyproject.toml`
/ packaging** -- this would block a real `pip install -e .` for anyone
setting the project up fresh.

No Docker available. `tests/fixtures/` (presumably Claude #8's shared
infra) did not exist in this session, so I built my own throwaway
stdlib-only fixture servers under `/home/claude/work/testrig/` (not
committed to the repo -- that's #8's ownership, not mine). Everything
below was run against real local sockets/TLS handshakes/protocol
byte-streams, not mocked at the Python level.

---

## 1. tls_scanner.py -- SOLID, 5/5 scenarios correct, fully deterministic

Built 5 real certificate scenarios (own CA + faketime for date-shifted
certs), served each on a subprocess bound to real port 443, ran the
actual `TLSScanner.run()` 5x per scenario (25 runs total):

| Scenario | Cert | Expected finding | Result (5/5 runs) |
|---|---|---|---|
| valid | CA-signed, CN=test-tls.local | none | **0 findings**, `protocol=TLSv1.3` -- correct |
| self-signed | self-signed, CN=test-tls.local | `tls_certificate_self_signed` (medium) | **matched every run**, verify_code=18 |
| hostname mismatch | CA-signed, CN=wrong-host.example | `tls_certificate_hostname_mismatch` (high) | **matched every run**, verify_code=62 |
| expired | CA-signed, expired Jan 2020 | `tls_certificate_expired` (high) | **matched every run**, verify_code=10 |
| not-yet-valid | CA-signed, valid from 2030 | `tls_certificate_not_yet_valid` (medium) | **matched every run**, verify_code=9 |

All categories/severities matched `HANDOFF_cliC_integration.md`'s
severity table exactly. Zero non-determinism across all 25 runs
(identical category/severity/confidence/verification_status every
time).

### [REASONED, NOT EXECUTED -- NEEDS TIER 1 RE-VERIFICATION] Weak-protocol / weak-cipher detection is likely dead code on modern hosts

Tried to genuinely execute this and could not: this sandbox's OpenSSL
3.0 (no legacy provider loaded) refuses to negotiate TLS 1.0/1.1 or
RC4/DES-class ciphers **client-side**, even when explicitly forced
(`ctx.set_ciphers('RC4')` itself raises `SSLError: no cipher can be
selected`; a TLS1.0-only handshake attempt raises
`NO_PROTOCOLS_AVAILABLE` before any bytes reach the server).

`tls_scanner.py`'s weak-protocol/cipher probes use a normal
`ssl.create_default_context()` on the scanner's own outbound
connection. If the scanner is ever run from a host with a similarly
modern OpenSSL build (which is now the default on most current Linux
distros), the scanner's own client **cannot offer** a weak
protocol/cipher to negotiate -- so it can never observe one, even
against a target that's still offering RC4 or TLS 1.0. This isn't a
logic bug in the code I can point to a line number for; it's an
environment-dependent behavior that needs verifying on a host with an
older OpenSSL/legacy-provider build to know whether it's a real gap in
production. Flagging explicitly rather than guessing either way.

---

## 2. port_scanner.py -- SOLID, fully deterministic, no false pos/neg

Built three real transport states plus one genuinely flapping port and
ran `PortScanner.run()` against `127.0.0.1` in `custom` mode:

- **Open** (2 real listeners) -> `open`, 5/5 runs, `confirmed_open`
- **Closed** (nothing listening) -> `closed`, 5/5 runs, `confirmed_closed`
- **Filtered** (`iptables -A INPUT/OUTPUT ... DROP`, real packet drop
  causing a real connect timeout, not a mock) -> `filtered`, 5/5 runs,
  `filtered_or_no_response`
- **Flapping** (listener toggles bound/unbound every 30ms) -> ran 15
  scans; got 14x `open` (both attempts landed while bound) and 1x
  **`inconsistent`** with attempts `['refused', 'connected']` --
  confirms the two-independent-connects design genuinely does what its
  docstring claims: a single-shot success/failure never gets reported
  as a final state without reproduction.

This module's design (double-verification before calling anything
open/closed, `inconsistent` as an honest fourth state) is the strongest
of the four I tested -- I found no false positive or false negative in
any run, deterministic or flapping.

---

## 3. service_scanner.py -- SOLID on canonical ports, one real design gap found

Ran the actual `PortScanner` -> `ServiceScanner` pipeline (real
`prior_results` wiring, not a stub) against 7 real protocol-shaped
fixture servers bound to their canonical ports (21/22/25/80/3306/6379/27017),
in two variants, 5 runs each (70 total scanner invocations):

**Vulnerable variant** (anon FTP, no-auth Redis, no-auth Mongo) --
5/5 runs identical:

| Port | Detected | Finding |
|---|---|---|
| 21 | vsFTPd 3.0.5 | `anonymous_ftp_login` (medium) |
| 22 | OpenSSH 9.6 | -- |
| 25 | Exim 4.97 | -- |
| 80 | nginx 1.18.0 | -- |
| 3306 | MySQL 8.0.35 | -- |
| 6379 | Redis 7.2.4 | `unauthenticated_redis_access` (critical) |
| 27017 | MongoDB (no version, as documented) | `unauthenticated_mongodb_access` (critical) |

**Hardened variant** (same ports, auth required / anon denied) -- 5/5
runs identical, **zero findings**, Redis/Mongo correctly fall back to
`verification_status=unverified` with no name/version guessed.

All 7 protocol identifications correct, all 3 active-check findings
fired exactly when the target was genuinely vulnerable and never
otherwise. Fully deterministic both directions.

### [EXECUTED] Real gap: detection is entirely port-number-routed, not protocol/banner-based

Before I moved the fixtures to canonical ports, I first ran the exact
same 10 protocol fixtures (correct banners, correct handshake bytes)
on **non-standard high ports** (10022, 10079, 10637, etc. -- as if
someone remapped SSH to a custom port, or Redis were bound somewhere
other than 6379, both common in real deployments). Result: **0/10
detected, 0 findings, 5/5 runs identical.**

This isn't a bug in the sense of "wrong output for the input it's
designed to handle" -- `_PASSIVE_PORTS`, `_TLS_PORTS`, `_HTTP_PORTS`,
and the explicit `port ==` checks (service_scanner.py lines 77-79,
436-533) are all keyed strictly by port number, and the module's own
docstring is honest that unmatched ports fall through to a generic
passive banner grab with no parsing. But it means: **a Redis instance
with no auth, sitting on any port other than 6379, will never trigger
`unauthenticated_redis_access` -- and a Mongo/SSH/FTP instance on a
remapped port gets the same silent miss.** Worth a product/scope
conversation (out of my remit to decide) about whether banner-content
sniffing on open-but-unrecognized ports is in scope for a future pass.

---

## 4. dns_scanner.py -- [EXECUTED] Confirmed silent-failure bug

Normal resolution against a real public domain (`anthropic.com`, 5/5
runs, order-normalized-deterministic): `A`, `AAAA`, `MX`, `NS`
correctly populated, `TXT` correctly empty (this domain has none via
this sandbox's resolver) -- `"Resolved 4/5 record types."`

Then reran the *identical* domain through the *identical* code path
with the resolver's nameserver swapped to `192.0.2.1` (RFC 5737
TEST-NET-1, guaranteed unreachable -- simulating a real DNS-outage /
firewalled-resolver condition, not a mock):

```
BLACKHOLED-RESOLVER result (took 25.5s):
 summary: Resolved 0/5 record types.
 records: {'A': [], 'AAAA': [], 'MX': [], 'NS': [], 'TXT': []}
```

**This is indistinguishable in the report from "this domain genuinely
has no DNS records of any kind"** -- both produce the identical
`records` shape and an identical-looking summary sentence. The cause
(`dns_scanner.py` line 45-46):

```python
except Exception:
    records[record_type] = []
```

catches `dns.resolver.NXDOMAIN`, `dns.resolver.NoAnswer`,
`dns.exception.Timeout`, and any unrelated bug identically. A reader
of the final report has no way to tell "confirmed: no MX record
configured" from "the DNS resolver never answered." This is exactly
the silent-failure-risk pattern called out in the task brief, and I
executed a real repro of it rather than just reading the code and
guessing.

**Secondary, related finding:** the 5 record-type lookups run
serially in a `for` loop (no `asyncio.gather`), each with a 5s
timeout/lifetime. In the blackholed-resolver repro this took **25.5s
wall-clock** for a single DNS module before the rest of the scan can
even start on the next module -- worth knowing regardless of the
exception-handling fix, since it compounds the cost of exactly the
failure mode above (a slow/unreachable resolver both silently
under-reports *and* stalls the scan for up to 25s doing it).

IP-literal targets correctly skip DNS resolution entirely and report
that explicitly (`"Target is an IP address; DNS resolution skipped."`)
-- no bug there.

### Scope note (not a bug)

`HANDOFF_cliC_integration.md`'s originating task description mentions
testing "a domain with intentionally misconfigured records (open zone
transfer... weak SPF/DMARC) vs a correctly configured one." As
currently implemented, `dns_scanner.py` only resolves and reports raw
A/AAAA/MX/NS/TXT values -- there is no zone-transfer attempt and no
SPF/DMARC policy parsing anywhere in this module, so that scenario
can't produce a finding because the capability doesn't exist yet, not
because it was tested and passed. Flagging so this doesn't get
silently assumed as "already covered."

---

## Summary

| Module | Verdict | Confirmed findings/behavior | Real bugs found |
|---|---|---|---|
| tls_scanner.py | Solid | 5/5 cert scenarios correct & deterministic | none found; weak-protocol/cipher path untestable here, flagged for re-verification |
| port_scanner.py | Solid | open/closed/filtered/inconsistent all correct & deterministic, incl. real flapping-port case | none found |
| service_scanner.py | Solid on canonical ports | 7/7 protocol+version IDs correct, 3/3 active-check findings correct both directions | design gap: no detection off canonical ports (scope note, not a defect) |
| dns_scanner.py | **Bug confirmed** | normal resolution correct & deterministic | blanket `except Exception` makes resolver failure indistinguishable from genuine no-record; serial (non-concurrent) lookups compound the stall |

All fixture code and driver scripts are in `/home/claude/work/testrig/`
(not part of the repo) if anyone wants to rerun or extend these.
