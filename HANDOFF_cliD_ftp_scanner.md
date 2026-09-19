# HANDOFF_cliD_ftp_scanner.md — Round 4, Prompt 8

## Summary

IMPLEMENTED `app/engine/scanners/ftp_scanner.py` (name: `"ftp_scanner"`),
a new, independent `ScannerModule`. Depends on `port_scanner` via
`context.prior_results` (fails gracefully, no-op summary, zero findings,
if that dependency is missing or 21/tcp isn't reported open — does not
re-scan the port itself).

Three checks, each producing its own `FindingCandidate` with full
Round-3 metadata (`finding_type`, `confidence`, `verification_status`,
`detection_method`, `affected_url` all populated, non-None):

1. **Anonymous login** (RFC 1635): `USER anonymous` / `PASS
   anon@example.invalid` on a fresh connection. A `230` final response
   is `high` severity, `finding_type="confirmed_vulnerability"`,
   `confidence="high"`. `raw_data["anonymous_login_check"]` carries the
   real greeting + final response text.
2. **Known-vulnerable banner match**: the `220` greeting is checked
   against a short, explicitly-named list (below). A match is `high`
   severity but `finding_type="potential_vulnerability"`,
   `confidence="medium"`, `manual_verification_required=True` — the
   description is explicit that this is a banner-string match, not
   confirmed exploitation.
3. **Common default credentials beyond anonymous**: up to 5
   `common_credential_pairs(service="ftp")` pairs (anonymous-style
   pairs excluded from this list since check 1 already covers RFC 1635
   anonymous login specifically), one connection per attempt, hard stop
   on first success, small fixed delay between attempts. A success is
   `high` severity / `confirmed_vulnerability`; the actual working
   password is never placed in the finding's title/description (only
   in `raw_data`), per the prompt's hygiene instruction.

## KNOWN-VULNERABLE-BANNER LIST + source of confidence

| Pattern matched | Label | Why it's on this list |
|---|---|---|
| `vsftpd\s*2\.3\.4` | vsftpd 2.3.4 | The publicly distributed vsftpd 2.3.4 source tarball was compromised (2011-06-30 to 2011-07-03) to include a backdoor triggered by a `:)` in the USER field, opening a root shell on TCP/6200. CVE-2011-2523; Metasploit module `vsftpd_234_backdoor`. The single most famous case in this category, exactly as the prompt names it. |
| `proftpd\s*1\.3\.3c` | ProFTPD 1.3.3c | The official ProFTPD 1.3.3c distribution on the project's own mirror was compromised (Nov 2010) to include a backdoor granting a root shell to any connecting client. Metasploit module `proftpd_133c_backdoor`. |
| `wu-?ftpd\s*2\.6\.0` | wu-ftpd 2.6.0 | Well-documented remotely-exploitable vulnerability class in wu-ftpd ≤2.6.0 (e.g. CVE-2000-0573 and related), public exploit code long available. |

Kept to exactly these three, per the prompt's instruction to only
include entries with real, well-documented confidence rather than
padding the list with plausible-sounding but unverified CVE claims.

## credentials.py state

**STUBBED.** `app/engine/scanners/credentials.py` (Prompt 5's file) was
**not present** in this sandbox. Stubbed locally inside
`ftp_scanner.py` with a `try/except ImportError` so the real module
drops in cleanly at integration time without touching this file.

Exact stub signature used (matches the documented contract exactly):

```python
def common_credential_pairs(service: str | None = None) -> list[tuple[str, str]]
```

If `service == "ftp"`, the stub reorders to prioritize
`("anonymous", "anonymous")` and `("ftp", "ftp")` first; otherwise
returns a general 10-pair admin/root/service-account default list.
`ftp_scanner.py`'s own credential-attempt logic already filters out any
pair whose username is `"anonymous"` before applying the attempt cap
(check 1 already covers real anonymous login with a proper email-style
password; re-trying the identical identity in check 3 would be
redundant, not additional signal) — this filtering happens regardless
of whether the real or stub `credentials.py` is in play, so it will
behave identically once Codex swaps in Prompt 5's real file, **as
long as Prompt 5's real signature matches the one documented above
exactly**. Codex should diff-check that before removing this file's
`try/except` fallback dependency.

## GATEKEEPER NEEDS

- Confirm Prompt 5's real `common_credential_pairs` signature is
  exactly `(service: str | None = None) -> list[tuple[str, str]]` —
  if it differs (e.g. keyword-only, different return shape), this
  module's `except ImportError` stub can simply be deleted once the
  real import at the top succeeds; no other code in this file
  references the stub by name elsewhere.
- No other new-file dependencies from this round.

## Safety reasoning

- All three checks are single-shot login/banner reads per connection;
  nothing is browsed, downloaded, uploaded, or modified after a
  successful login (anonymous or credentialed) — `QUIT` is sent and
  the connection is closed immediately.
- Check 3 is capped at 5 attempts total (`_MAX_CREDENTIAL_ATTEMPTS = 5`,
  enforced by slicing the pair list, not just documented — see test 7
  below), stops immediately on first success (test 8), and sleeps 1s
  between attempts (`_INTER_ATTEMPT_DELAY_SECONDS`) since
  `context.rate_limiter` is not currently threaded through this
  module (it's an HTTP-focused primitive per `base.py`'s own comment;
  this module is raw-socket FTP, so a fixed self-throttle is used
  instead, same reasoning as the SHARED CONTEXT's throttle guidance).

## Test output (EXECUTED, synthetic — see NOT VERIFIED below)

Script: `test_ftp_scanner_synthetic.py` (repo root, not wired into
`tests/`). Mocks `asyncio.open_connection` with a per-session queue of
scripted byte responses; no real socket/network touched.

```
[PASS] skips cleanly when port 21 not open
[PASS] skips gracefully when port_scanner didn't run
[PASS] anonymous login success produces a HIGH finding with full metadata
[PASS] anonymous login refusal produces no anonymous_ftp_login finding
[PASS] vsftpd 2.3.4 banner match produces HIGH, hedged finding
[PASS] unremarkable banner produces no known_vulnerable_ftp_banner finding
[PASS] credential attempt cap is enforced
[PASS] credential loop stops immediately after first success

8/8 assertions passed
```

`python3 -m py_compile app/engine/scanners/ftp_scanner.py` also passes
clean.

## registry.py diff (proposed, NOT applied — Codex applies this)

```diff
     "api_security_scanner": ApiSecurityScanner(),
+    "ftp_scanner": FTPScanner(),
```

(with the corresponding `from app.engine.scanners.ftp_scanner import
FTPScanner` added to registry.py's import block — exact placement
left to Codex per this round's "append at the end" convention, same
as the other 8 new modules.)

## FILES CREATED

- `app/engine/scanners/ftp_scanner.py`
- `test_ftp_scanner_synthetic.py` (scratch test script, not under
  `tests/`)
- This handoff file

## NOT VERIFIED

- No live network access was used or assumed anywhere in this work —
  all three checks were validated only against synthetic/mocked FTP
  protocol byte sequences, per the round's EFFICIENCY RULES. Real
  vsftpd/ProFTPD/wu-ftpd banner text, real anonymous-login server
  behavior variations (some servers respond `230` to `USER anonymous`
  alone without ever requesting a password — check 1 in
  `_attempt_login` already handles that branch, but it's untested
  against a real such server), and real-world credential-pair timing/
  lockout behavior are all reasoned-through, not executed against a
  live target. The human's single Docker-rig validation pass should
  include at least one vsftpd container to exercise the banner-match
  path for real.
- `credentials.py`'s real implementation was not available to test
  against — only the locally-stubbed version was exercised.

## KNOWN LIMITATIONS / OBSERVATIONS

- `service_scanner.py` already runs its own, independent anonymous-FTP
  check (`_probe_ftp_anonymous`) as part of its per-port enumeration
  pass on port 21, using pre-Round-3 bare `FindingCandidate` calls
  (no `confidence`/`verification_status`/`finding_type`/
  `detection_method` populated there). This module's anonymous-login
  check is intentionally independent (per `base.py`'s module-isolation
  contract — one module cannot assume another ran or share its live
  connection) and will likely produce a second, better-annotated
  finding for the same underlying condition. Not this file's call to
  deduplicate or edit `service_scanner.py` — flagging for Codex/the
  gatekeeper to decide whether to suppress/merge at the orchestrator
  or report layer.
- Per the PARALLELISM PROTOCOL, this could factor out shared logic
  with `exposed_service_scanner` (Prompt 2) — both modules do a raw
  TCP connect + protocol-native read against a `port_scanner`-confirmed
  port and both consume `common_credential_pairs()`. Noting for the
  gatekeeper as a possible shared-helper extraction in a later round,
  not attempted here (out of file-ownership scope).
- FTP over implicit/explicit TLS (FTPS, port 990 or `AUTH TLS` on 21)
  is not handled — all three checks assume a plain-text FTP session.
  Out of scope per the prompt's spec (no TLS mentioned); noting as a
  gap for a possible future prompt.
