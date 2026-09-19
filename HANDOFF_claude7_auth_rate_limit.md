# HANDOFF: Claude #7 — Wire up `--auth-config` and `--rate-limit`

**TIER 2.** `pip install -e .[cli]` fails in this sandbox (no outbound
network access — `setuptools>=68` can't be resolved from PyPI), and
`httpx`/`pydantic`/`typer`/`rich`/`pytest` are all unimportable as a
result. Every claim below is labeled `[VERIFIED BY EXECUTION]` or
`[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]`. Nothing in
this handoff should be treated as "tested" in the normal sense without
a Tier 1 re-run.

## Summary

Before this change, `--auth-config` resolved into
`ScanContext.auth_headers`/`auth_cookies` and `--rate-limit` into
`ScanContext.rate_limiter`, but neither was consumed by any scanner's
own HTTP request code — both flags silently did nothing. Fixed by
centralizing consumption in `http_client.py` rather than
reimplementing header/cookie merging and throttling in all 17 HTTP-
based scanner modules:

- `make_client(context=None)` now applies `context.auth_headers` /
  `context.auth_cookies` as the httpx client's *default*
  headers/cookies (httpx merges these with any per-request headers
  automatically, per-request wins on collision).
- New `throttle(context)` awaits `context.rate_limiter.acquire()` when
  set; `safe_get(..., context=...)` calls it internally before every
  GET.
- `determine_base_url(..., context=...)` forwards to `safe_get` so
  even the scheme-detection probe is rate-limited.

Every scanner opts in by threading `context` through to
`make_client(context)` and passing `context=context` on each
`safe_get()`/`determine_base_url()` call it already makes (these
functions already had `context` in scope inside `run()`).

## Files changed

- `app/engine/scanners/http_client.py` — the core change (see above).
- `app/engine/scanners/base.py` — **not modified**; `auth_headers`/
  `auth_cookies`/`rate_limiter` fields already existed on
  `ScanContext` from the prior round. Read-only for this task, per the
  shared preamble's "coordinate, don't touch" rule with Claude #8 (who
  also touches this file for `--modules`/`--exclude-modules`
  skip-before-run — no overlap in what either of us changed there,
  since I made zero edits to it).
- 17 scanner modules, minimal targeted edits (add `context` argument
  to existing calls only, no new request logic):
  `api_security_scanner.py`, `command_injection_scanner.py`,
  `csrf_scanner.py`, `directory_scanner.py`, `header_scanner.py`,
  `http_method_scanner.py`, `idor_scanner.py` (see exception below),
  `insecure_deserialization_scanner.py` (incl. its `_handle_java`/
  `_handle_php` methods), `open_redirect_scanner.py`,
  `robots_scanner.py`, `security_header_scanner.py` (incl. its
  `_check_cors` helper), `sensitive_file_scanner.py`, `sqli_scanner.py`,
  `ssrf_scanner.py` (incl. `_confirm_content_reflection`/
  `_timing_indicator`), `ssti_scanner.py`, `technology_scanner.py`,
  `xss_scanner.py`, `xxe_scanner.py` (its own local `_safe_post()`
  helper now also calls `throttle()`).
- New tests: `tests/unit/test_http_client_context.py`,
  `tests/unit/test_scanner_context_wiring.py` (see Testing below).

## Deliberate exception: `idor_scanner.py`

`idor_scanner.py`'s module docstring states its whole methodology
depends on every probe being sent **anonymously** — it's proving that
an object is reachable *without* authorization, not re-confirming
access an authenticated session would already have. Applying
`--auth-config` there would silently change what the module proves
without changing its "unauthenticated" self-description in its own
docstring/findings text, which is worse than not supporting auth at
all (a false sense of what was actually tested).

So: `idor_scanner.py` calls `make_client()` with **no** context (auth
never applied there, by design), but still threads `context=context`
through its `safe_get()` calls (via a new `context` parameter on
`_probe_template`) so `--rate-limit` still applies — throttling
doesn't touch headers/cookies, so there's no methodology conflict
there. This is flagged as a recommendation, not silently resolved: **the
gatekeeper should confirm this is the right call.** An alternative
worth considering (not implemented here, to stay in scope): a
`--auth-config`-aware IDOR mode that explicitly registers/uses two
distinct authenticated identities to test cross-*tenant* IDOR, as a
genuinely different (and arguably stronger) check than what this
module does today — that's a design decision bigger than "consume the
existing flag," so I left it as a flagged idea rather than building it.

## Flagged out-of-scope items (not edited, per ground rule #1)

- **`port_scanner.py`**: `app/cli/throttle.py`'s own module docstring
  explicitly names "port_scanner sweeping many ports" as an intended
  `RateLimiter` use case, but `port_scanner.py` uses raw asyncio TCP
  sockets, not `http_client.py` — no auth concept applies (TCP, not
  HTTP), and wiring in `context.rate_limiter.acquire()` before each
  connection attempt would mean editing `_tcp_attempt`/`_check_port`/
  `_confirm_tcp_result`/the `initial_check`/`classify`/`bounded_check`
  closures in `run()`. My task's file list says "every individual
  scanner module's **HTTP**-request code" — port scanning isn't HTTP,
  so I left this un-edited and am flagging it instead of silently
  expanding scope. Recommend a follow-up task specifically for
  `port_scanner.py` (and, by the same logic, `service_scanner.py` if
  it does many raw probes) rather than folding it into mine.
- **`dns_scanner.py`, `service_scanner.py`, `tls_scanner.py`,
  `email_security_scanner.py`**: no `http_client.py` usage (0 matches
  in the original survey), same reasoning as above — flagged, not
  touched.

## Testing

**`tests/unit/test_http_client_context.py`** [VERIFIED BY EXECUTION
for the mirrored-logic portion]: `http_client.py` itself can't be
imported here (module-level `import httpx`), so — following the exact
pattern the codebase's own `tests/unit/test_http_client.py` already
established for this same constraint — the `throttle()` function is
copied verbatim (it has no httpx dependency) and `make_client()`'s
header/cookie derivation logic is mirrored exactly (the part before
the unimportable `httpx.AsyncClient(...)` construction). I ran this
mirrored logic directly via a manual `asyncio.run()` script before
writing the persisted test file:

```
3 throttle() calls at 10rps took 0.201s (expect ~0.2s: first free, then 2x0.1s)
50 throttle() calls with no rate_limiter took 0.0000s (expect ~instant)
ALL SMOKE ASSERTIONS PASSED
```

This is real execution against the actual `app.cli.throttle.RateLimiter`
and `app.engine.scanners.base.ScanContext` (both pure-stdlib, both
import cleanly in this sandbox) — not reasoning. What it does **not**
prove: that the real `http_client.py` functions (not the mirror) behave
identically, or that httpx actually sends the derived headers/cookies
over the wire. That needs Tier 1.

**`tests/unit/test_scanner_context_wiring.py`** [VERIFIED BY EXECUTION
of the check logic itself, run manually outside pytest since pytest
isn't installed either]: a source-level structural regression test —
for each of the 17 HTTP-based scanners, asserts the source calls
`make_client(context)` (not bare `make_client()`) and that every real
`safe_get()`/`_safe_post()` call site (anchored on `await`, so a
comment mentioning `safe_get()` in prose can't produce a false pass)
includes `context=context`. Also specifically checks `idor_scanner.py`
for the opposite pattern (bare `make_client()` + `context=context` on
its `safe_get()` calls), and that `http_method_scanner.py` /
`xxe_scanner.py` call `throttle(context)` directly at their non-
`safe_get` call sites. I ran this exact check logic as a standalone
script against the real files in this repo before writing the
persisted pytest file, and it reported `ALL STRUCTURAL CHECKS PASS`
with zero failures on the current source.

This test **cannot** prove the wiring is behaviorally correct — a
scanner could pass every one of these string checks while still, say,
passing `context` to the wrong parameter, or `make_client` could have
a bug in how it turns `context` into `httpx.AsyncClient(...)` kwargs
that no source-level check would catch. It exists specifically to
catch *regression* (someone reverting or half-reverting this wiring
later), not to substitute for real integration testing.

**What Tier 1 must still verify** (explicitly NOT done here):
1. Import each scanner module for real (needs httpx) and run its
   `run()` against a mock/fixture httpx transport, asserting the
   actual outbound `httpx.Request` objects carry the configured
   auth headers/cookies.
2. A real local test app with a genuinely authenticated-only endpoint
   (401/403 without credentials, 200 with) — confirm a scan with
   `--auth-config` reaches it and one without doesn't. This was
   supposed to use Claude #8's shared fixture servers per the updated
   task instructions, but #8's `tests/fixtures/` didn't exist yet at
   the time I did this task in this session — **this verification is
   still outstanding and should not be treated as done.**
3. An end-to-end `--rate-limit` timing test against a real scan (not
   just the isolated `throttle()` unit test above) — confirm a full
   module run's actual request cadence matches the configured rate.
4. Confirm `httpx.AsyncClient(headers=..., cookies=...)` really does
   merge with (not silently overwrite/be-overwritten-by) per-request
   `headers=` arguments the way I've asserted in comments throughout
   `http_client.py` — this is standard, well-documented httpx
   behavior, but I have not run it in this sandbox to confirm it against
   this project's exact httpx version pin.

## What was explicitly NOT done, and why

- No changes to `app/cli/auth.py` or `app/cli/throttle.py` themselves
  — both were already complete and correct from the prior round; this
  task was specifically about *consuming* what they already produce,
  not changing how they produce it.
- No changes to `base.py` (see Files changed above).
- `port_scanner.py`/`dns_scanner.py`/`service_scanner.py`/
  `tls_scanner.py`/`email_security_scanner.py` left untouched — flagged
  above, not silently expanded into.
- The IDOR-with-two-authenticated-identities idea (see exception
  section) was not built — flagged as a design recommendation, not a
  bug fix, and out of this task's scope.
- No `docker-compose`/fixture-server work — that's Claude #8's task;
  I was blocked on verifying against it because it didn't exist yet in
  this session (see Testing, item 2).

## Cross-cutting issues for the gatekeeper

1. **Confirm the `idor_scanner.py` exception is the intended
   behavior**, not an oversight — it's the one scanner in the fleet
   that will keep ignoring `--auth-config` even after this fix, by
   design.
2. **This entire change is Tier 2 (unexecuted against real httpx)** —
   before merging, someone in a networked/Tier-1 environment should
   re-run `python3 -m pytest tests/unit/test_http_client_context.py
   tests/unit/test_scanner_context_wiring.py` for real, plus the
   broader existing scanner test suite, to catch anything the source-
   level checks here structurally can't (e.g. a typo in an f-string
   key name, or an actual httpx version quirk in the header-merge
   behavior).
3. **`base.py` shared-file coordination with Claude #8**: I made zero
   edits to `base.py` in this task (the fields I needed already
   existed). If #8's `--modules`/`--exclude-modules` skip-before-run
   work also needed zero `base.py` changes, there's no actual conflict
   to resolve — but that should be confirmed against #8's own handoff,
   not assumed from mine.
4. **Port-scanning/raw-socket modules remain rate-limiter-unaware**
   despite `throttle.py`'s own docstring naming `port_scanner` as an
   intended use case — see the flagged item above. Recommend a
   dedicated follow-up rather than folding it into a "gatekeeper fixes
   it inline" pass, since it touches `port_scanner.py`'s concurrency
   structure (semaphore + `asyncio.gather` over closures), not just a
   one-line `context` threading like the HTTP scanners.
