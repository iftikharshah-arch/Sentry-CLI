# HANDOFF — Prompt 4: SMTP open-relay test (`smtp_relay_scanner.py`)

## FILES CREATED
- `app/engine/scanners/smtp_relay_scanner.py` (new file; I do not own
  `email_security_scanner.py` and did not touch it)

## REGISTRY.PY DIFF (proposed, not applied — Codex owns `registry.py`)

Import block (alphabetical, matching existing style):
```python
from app.engine.scanners.smtp_relay_scanner import SmtpRelayScanner
```

`MODULE_EXECUTION_ORDER` — append after `"email_security_scanner"`,
consistent with registry.py's stated rule that thematically-related
new modules still append at the end of the ordered list rather than
being interleaved (I read the existing docstring's rationale for this
and am following the same convention, not inventing a new one):
```python
    "smtp_relay_scanner",
```
(after the existing 23 entries, i.e. at the very end, next to the
other Round 4 additions Codex will be integrating together)

`REGISTRY` dict:
```python
    "smtp_relay_scanner": SmtpRelayScanner(),
```

## IMPLEMENTED
- MX resolution via `dns.asyncresolver`, matching
  `email_security_scanner.py`'s exact resolver setup (timeout=5,
  lifetime=5) and `dns_scanner.py`'s exception-handling shape
  (NXDOMAIN/NoAnswer → confirmed-absence status; Timeout/NoNameservers
  → distinct "didn't get a real answer" status, never conflated).
- Per-MX-host raw SMTP conversation: banner → EHLO (falls back to HELO
  once if EHLO is rejected) → `MAIL FROM:<relaytest-source@vscan-relay-
  source.invalid>` → `RCPT TO:<relaytest-dest@vscan-relay-dest.invalid>`
  → **QUIT**, unconditionally, immediately after reading the RCPT TO
  response. Two *different* `.invalid` domains are used for envelope
  sender/recipient specifically so an accepted RCPT TO demonstrates
  relaying for an unrelated third party, not just local acceptance of
  mail addressed to the target's own domain.
- Protocol logic (`run_relay_probe`) is split from socket I/O
  (`_probe_mx_host`) behind a small `SmtpTransport` protocol, so the
  actual relay-negotiation logic is unit-testable against a fake
  in-memory transport with scripted response lines instead of a real
  socket.
- Multi-line SMTP response parsing (continuation lines with `-` in the
  4th column), bounded at 20 lines so a malformed/adversarial server
  can't stall the read loop.
- Severity HIGH if any MX host accepts the relay test; one finding
  aggregating all accepting hosts (mirrors the "any nameserver
  allowed" single-finding shape used for the AXFR check in this same
  round, per the SHARED CONTEXT's convention-matching instruction).
  Port-25-unreachable/timeout/refused per host is treated as the
  common, expected case — not a finding — and doesn't fail the whole
  module (one dead MX host doesn't block checking the others,
  `asyncio.gather` runs all hosts concurrently).
- All METADATA STANDARD fields populated on the finding:
  `finding_type="misconfiguration"`, `confidence="high"`,
  `verification_status="confirmed"`, `detection_method` describing the
  exact probe, `affected_url="smtp://<host>:25"`, `root_cause_key`.
- `raw_data` includes, per MX host: outcome, banner, MAIL FROM/RCPT TO
  response lines, error (if any), and explicit `quit_sent`/`data_sent`
  booleans — the latter is always `False` and is carried through to
  `raw_data` deliberately, so the safety boundary is visible in the
  report output itself, not just in code.
- IP targets and "no MX records" both produce a clean, non-error
  `ModuleResult` (not-applicable / no-op), same pattern as
  `email_security_scanner.py`'s IP-target handling.
- `revalidate_before_connect(context.target_value)` called at the top
  of `run()`, per the base-class contract.

## SAFETY BOUNDARY — explicit confirmation (quoted lines)

The DATA command is **never constructed or sent anywhere in this
file**. Every literal occurrence of the string `"DATA"` in
`smtp_relay_scanner.py` is documentation, not a protocol command:

```
10: This module NEVER sends SMTP DATA and NEVER causes an email to
19: `_probe_mx_host`/`run_relay_probe` below -- the string "DATA" does not
147:    denied. Never constructs, references, or sends a DATA command --
176:        # Stop here per the safety boundary -- DATA is never sent.
273:        detection_method="Raw SMTP MAIL FROM/RCPT TO probe using two distinct .invalid envelope addresses, stopped before DATA",
```

`run_relay_probe` sends exactly four commands in the accepted/denied
paths — `EHLO`/`HELO`, `MAIL FROM`, `RCPT TO`, `QUIT` — and nothing
else. `QUIT` is sent unconditionally right after the RCPT TO response
is read, on both the accepted and denied branches (see test 1 and
test 2 below, both assert `"QUIT" in sent` and
`not any("DATA" in line.upper() for line in sent)` as real test
assertions, not code comments).

## EXECUTED (test output)

Ran `python3 /home/claude/work/test_smtp_relay_scanner.py` — a
standalone script (not wired into `tests/`) exercising
`run_relay_probe` against a fake in-memory `SmtpTransport` with
scripted response lines, no real sockets:

```
[PASS] accepted case -> outcome=relay_accepted
[PASS] accepted case -> QUIT sent
[PASS] accepted case -> DATA never sent
[PASS] accepted case -> data_sent flag is False
[PASS] denied case -> outcome=relay_denied
[PASS] denied case -> QUIT still sent
[PASS] denied case -> DATA never sent
[PASS] no-banner case -> outcome=unreachable
[PASS] multi-line EHLO -> still reaches RCPT stage
[PASS] multi-line EHLO -> denied correctly
[PASS] MAIL FROM / RCPT TO use distinct .invalid domains

All assertions passed.
```

Covers: relay accepted (250 responses), relay correctly denied
(550), connection/read failure (unreachable), and multi-line EHLO
response parsing.

## NOT VERIFIED
- No live network testing was performed against any real target, per
  EFFICIENCY RULES — nothing in this handoff involved a real MX host
  or real port-25 connection.
- `dnspython` was not present in my sandbox by default; I installed it
  from PyPI (already an existing project dependency per the shared
  context, so this is not a new dependency, just a local sandbox gap)
  to syntax/import-check the module. The actual `_resolve_mx_hosts`
  DNS-lookup path is STATICALLY REVIEWED against
  `email_security_scanner.py`'s and `dns_scanner.py`'s already-working
  patterns, not independently executed against a real resolver.
- `_probe_mx_host`'s real `asyncio.open_connection` path (the actual
  socket connect) is STATICALLY REVIEWED, not executed — only the
  transport-agnostic `run_relay_probe` protocol logic was exercised,
  via the fake transport, since exercising the real socket path would
  require a live target.

## GATEKEEPER NEEDS
- I added a call to `revalidate_before_connect(host)` for each
  resolved MX host, in addition to the required
  `revalidate_before_connect(context.target_value)` on the domain
  itself. The base-class contract only explicitly requires
  revalidating "the target," and no other Round 4 module I can see
  needed this pattern (none of them open a raw connection to a
  *different* resolved hostname the way this one does to MX hosts) —
  flagging this as a judgment call for gatekeeper review: is
  revalidating the resolved MX host itself the right SSRF-protection
  posture here, or should it be scoped differently? I erred toward
  the stricter/safer option rather than skip it.
- Not a blocker, but worth Codex knowing: this module and the DNS
  zone-transfer module (Prompt 1) are the only two in this round that
  connect to a *secondary*, non-target hostname (MX hosts / NS hosts)
  rather than the target directly. If Prompt 1 settled on a different
  convention for revalidating those secondary hosts, it may be worth
  reconciling the two into one shared convention at integration time.

## KNOWN LIMITATIONS / OBSERVATIONS
- The known-vulnerable-banner-matching idea (à la Prompt 8's FTP
  banner list) was NOT added here — out of scope for this prompt,
  which is about relay *behavior*, not banner fingerprinting. Noting
  only because `_read_smtp_response` already captures the raw 220
  banner text in `raw_data`, so a future round could add that check
  cheaply by reusing the existing banner field rather than
  re-plumbing anything.
- If a server accepts EHLO/HELO but the connection drops mid-probe
  (between MAIL FROM and RCPT TO), that host is currently reported as
  `protocol_error` rather than a finer-grained "partial negotiation"
  state. This seemed like reasonable enough resolution for this scope
  — didn't add a fifth outcome category for what should be a rare
  edge case.
