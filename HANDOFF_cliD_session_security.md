# HANDOFF_cliD_session_security.md -- Prompt 7: session_security_scanner

## IMPLEMENTED

`app/engine/scanners/session_security_scanner.py`, module name
`session_security_scanner`, class `SessionSecurityScanner`. Owns only
this one new file, per this round's OWNERSHIP RULE.

Two independent checks, both against the apparent session cookie
(matched by name via the same marker set `security_header_scanner.py`
and `csrf_scanner.py` already use: `session`, `sessid`, `auth`,
`token`, `jwt`, `sid`, plus `phpsessid` / `connect.sid` added for
common-framework coverage):

1. **Session fixation susceptibility** -- capture the session cookie
   value from a pre-auth GET, submit a plausible-looking (not
   necessarily correct) credential pair to a discovered login form via
   POST, and compare the session cookie value before vs. after. Same
   value = susceptible pattern, MEDIUM severity. Login-form discovery
   is minimal and bounded: homepage + `login`, `signin`, `sign-in`,
   `admin`, `wp-login.php`, accepting the first page whose HTML
   contains both a `<form` tag and a `type="password"` input -- same
   spirit as `csrf_scanner.py`'s and Prompt 5/6's discovery approach,
   deliberately not importing another module's discovery code (module
   isolation, SCAN_MANAGER.md §9).
2. **Predictable session tokens** -- 4 fresh, unauthenticated session
   cookie samples (`_TOKEN_SAMPLE_COUNT = 4`, within the prompt's
   3-5 range), 0.5s apart so the probes don't look like a burst. Three
   independent pattern checks run against the sample set (see exact
   heuristic below); the strongest one that fires determines the
   finding.

## Exact "looks non-random" heuristic (spelled out for reimplementation)

Given `samples: list[str]` (the raw session cookie values, in
request order):

1. **Sequential integers -- HIGH.** All samples must be purely
   numeric (`str.isdigit()`); if so, compute the set of consecutive
   differences `{b - a for a, b in zip(samples, samples[1:])}` (as
   integers). If that set is exactly `{1}` (every step is +1, no
   exceptions), it's flagged sequential. Any non-numeric sample, or
   any non-uniform / non-+1 step, and this check does not fire.
2. **Shared prefix/suffix -- MEDIUM, only checked if #1 didn't fire.**
   Requires >=2 samples and a shortest-sample length >= 6. Walk
   character-by-character from the start; the run length where every
   sample has the identical character at that position is the shared
   prefix length. If that's >= 6, report the shared prefix. Otherwise
   repeat from the end for a shared suffix, same >=6 threshold. Only
   one of prefix/suffix is reported (prefix checked first). This is
   deliberately crude -- it catches things like `USRSESS-0001`,
   `USRSESS-0002`, ... sharing `USRSESS-000`, not statistical
   correlation.
3. **Suspiciously short -- MEDIUM (same finding as #2, they're OR'd
   into one description if both fire).** Every sample is under 16
   characters (`_MIN_HIGH_ENTROPY_LENGTH = 16`) -- an arbitrary but
   documented floor below which a "session token" claim is on its
   face implausible for a modern high-entropy identifier.

Checks #2 and #3 are folded into a single MEDIUM finding (not two
separate findings) when either or both fire, with the description
listing which reason(s) applied -- avoids the same
summary-count-drift bug class `security_header_scanner.py`'s docstring
already documents having fixed once (counting distinct concerns, not
distinct code branches).

Everything above is pure, dependency-free logic living in 4 free
functions (`check_fixation`, `check_sequential`, `check_shared_affix`,
`check_short_tokens`) precisely so it's directly unit-testable without
mocking HTTP -- see EXECUTED test output below.

## STATICALLY REVIEWED

- The HTTP-plumbing paths: `_find_login_form_action` (bounded
  homepage + 5-path discovery via `safe_get`, matches
  `csrf_scanner.py`'s pattern), `_safe_post_form` (a local POST helper
  mirroring `xxe_scanner.py`'s `_safe_post` exactly for cap/timeout
  discipline, kept local rather than added to shared `http_client.py`
  for the same stated reason `xxe_scanner.py` gives), and the `run()`
  orchestration wiring these together plus `context.rate_limiter` /
  `--rate-limit` support (via `throttle()`, applied automatically by
  every `safe_get` call and explicitly by `_safe_post_form`).
- `revalidate_before_connect(context.target_value)` is called once at
  the top of `run()`, before any connection, per `base.py`'s binding
  requirement.
- Reviewed against `security_header_scanner.py`'s and
  `csrf_scanner.py`'s conventions for `raw_data` shape,
  `FindingCandidate` metadata population (`finding_type`,
  `confidence`, `verification_status`, `detection_method` all
  non-None on both finding types), and hedged description tone.

## EXECUTED

`_manual_test_session_security_scanner.py` (compact script, not wired
into `tests/`, per this round's rules) -- 13 real assertions against
the actual pure functions imported from the real
`session_security_scanner.py` file:

```
PASS: fixation: identical values -> susceptible
PASS: fixation: different values -> not susceptible
PASS: fixation: missing pre/post value -> not susceptible
PASS: sequential: strictly incrementing integers detected
PASS: sequential: properly randomized values NOT flagged as sequential
PASS: sequential: non-numeric values NOT flagged
PASS: shared_affix: common prefix detected
PASS: shared_affix: high-entropy random values -> no shared affix
PASS: short_tokens: all under threshold -> flagged
PASS: short_tokens: high-entropy 32+ char values -> not flagged
PASS: extract_session_cookie: matches a 'session' marker in cookie name
PASS: extract_session_cookie: non-session cookie name -> None
PASS: extract_session_cookie: no set-cookie header -> None

13 passed, 0 failed
```

This covers the three scenarios the prompt asked for -- "identical
before/after auth attempt" (fixation), "clearly sequential values"
(predictable), "properly randomized, changing values" (no
finding) -- plus the supporting cookie-extraction logic, all with real
assertions rather than eyeballing.

## NOT VERIFIED

- `httpx` and `pydantic` (a transitive import via
  `app.config.settings`) are not installed in this sandbox and one
  `pip install --break-system-packages httpx` attempt failed with "no
  matching distribution found" (no network access, per this round's
  EFFICIENCY RULE 1 nothing further was attempted). The test script
  therefore stubs both, plus `app.engine.scanners.base`,
  `app.engine.scanners.http_client`, and
  `app.engine.security.target_validation`, in `sys.modules` so the
  real module file can still be imported and its pure logic actually
  executed. The HTTP call paths themselves
  (`safe_get`/`_safe_post_form`/`determine_base_url`/`make_client`
  interplay, real header/cookie parsing off a real httpx response)
  were not exercised end-to-end against real httpx objects -- only
  statically reviewed against `http_client.py`'s and
  `xxe_scanner.py`'s established, already-accepted patterns.
- No live network target was used anywhere, per this round's rule 1.

## FILES CREATED

- `app/engine/scanners/session_security_scanner.py` (new module)
- `_manual_test_session_security_scanner.py` (compact test script,
  repo root of `backend/`, not wired into `tests/`)
- `HANDOFF_cliD_session_security.md` (this file)

## GATEKEEPER NEEDS

Registry diff (one line, to be applied by Codex -- this file never
touched `registry.py` directly, per OWNERSHIP RULE):

```python
"session_security_scanner": SessionSecurityScanner(),
```

with the corresponding import:

```python
from app.engine.scanners.session_security_scanner import SessionSecurityScanner
```

and append `"session_security_scanner"` to `MODULE_EXECUTION_ORDER`
(no ordering dependency on any other Round 4 module; this module does
not read `context.prior_results` from any other new module).

A real (non-stubbed) run of `_manual_test_session_security_scanner.py`
-- or better, a real httpx-backed integration test -- against an
environment with `httpx`/`pydantic` actually installed is recommended
before this ships, to confirm the header/cookie parsing behaves as
reviewed against real `httpx.Response` objects rather than the stub
used here.

## KNOWN LIMITATIONS / OBSERVATIONS

- Login-form discovery only recognizes a form as "login-shaped" via a
  `type="password"` input substring match on lowercased HTML with
  quotes normalized (`'` -> `"`). A login form using unusual
  attribute ordering/whitespace or a JS-rendered (non-SSR) password
  field would not be found; the fixation check then cleanly no-ops
  (`fixation_checked: false` in `raw_data`, reflected in the summary)
  rather than erroring.
- The fixation check submits one plausible-looking (fake) credential
  pair to test session persistence -- it never needs the login to
  actually succeed, and never inspects whether it succeeded; this is
  intentionally different from Prompt 5/6's "does the login succeed"
  goal, so no `common_credential_pairs()` dependency exists here.
- Like `security_header_scanner.py` and `csrf_scanner.py` before it,
  this module only sees the *last* `Set-Cookie` header value if a
  target sends multiple `Set-Cookie` headers (httpx response header
  dict collapse) -- a pre-existing, already-accepted limitation in
  this codebase, not something newly introduced here.
- Observation, not a fix (staying in scope): `csrf_scanner.py`,
  `session_security_scanner.py`, and presumably Prompt 5/6's modules
  now each independently re-implement a near-identical
  bounded-login/form-discovery routine. This could be factored out as
  a shared helper -- noting for the gatekeeper, not doing it here
  (OWNERSHIP RULE / scope creep rule).
