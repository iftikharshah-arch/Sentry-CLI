# HANDOFF_claude3_access-control-scanners.md

**TIER 2** — no outbound network access in this sandbox (`pip install
-e .[cli]` failed: no PyPI access; `import httpx, dns, pydantic,
typer, rich` fails with `ModuleNotFoundError: No module named
'httpx'`). `pytest` is also not importable. Every claim below is
either `[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]` or,
where I could check something with the stdlib alone (no third-party
deps needed), explicitly marked `[VERIFIED BY EXECUTION — stdlib
only]`. Nothing in this handoff should be read as "this scanner is
accurate/inaccurate" in a confirmed sense — it's a source-level
correctness review, not a measured FP/FN run against a live target.

## Scope

Owned files (per task): `app/engine/scanners/csrf_scanner.py`,
`ssrf_scanner.py`, `idor_scanner.py`, `open_redirect_scanner.py`, and
their tests. Read-only: `app/engine/security/target_validation.py`.

## What I did

1. Read all four owned scanner modules line-by-line, plus the shared
   `http_client.py` (`safe_get`, `determine_base_url`, `make_client`)
   and `base.py` (`ScanContext`/`ScannerModule` contract) they all
   depend on, plus `target_validation.py` (read-only).
2. Read the three existing test files (`test_csrf_scanner.py`,
   `test_ssrf_scanner.py`, `test_open_redirect_scanner.py`) to see
   what's already covered before writing anything new.
3. Discovered `test_idor_scanner.py` **did not exist at all** — zero
   test coverage for `idor_scanner.py`. Wrote one from scratch,
   matching the existing `httpx.MockTransport` + `async_noop_revalidate`
   convention. All assertions in it are reasoned-through, not run.
4. Used the stdlib `ipaddress` module directly (no project deps
   needed) to actually execute a check against `target_validation.py`'s
   IP-blocklist logic for known SSRF bypass encodings — see §5 below.
   This is the one place in this handoff with real execution behind
   it, not just source reading.
5. Did NOT modify any of the four scanner `.py` files themselves.
   Every issue found below is reported as a flagged finding, not a
   silent fix — see "What I deliberately did NOT do" for why.

## 1. `open_redirect_scanner.py` — strongest of the four

This module is the best-designed of the four for false-positive
avoidance: it uses a non-resolvable probe domain
(`open-redirect-probe.example.com`, RFC 2606 reserved — the scanner
itself never has to connect to it, and it can't accidentally resolve
to something real), requires an *exact* scheme+host+port+path match on
the reflected `Location` header (`_is_exact_external_probe`), runs a
same-token relative "control" request first to rule out static
catch-all redirects, and reproduces the finding on a second request
before calling it "confirmed."

**Existing test coverage is already solid** (userinfo-smuggling in
the Location header, non-reproducible/flaky redirects, relative and
same-origin redirects, never-follows-redirect). I did not find a false
positive path in this module.

**False-negative risk (design trade-off, not a bug) — flagged, not
fixed:** `_is_exact_external_probe` requires `parsed.path ==
expected_path` exactly (open_redirect_scanner.py:37). A target that
normalizes the redirect target before emitting it — e.g. appends a
trailing `/`, re-encodes a character, or preserves a query string —
would fail this exact-match check and be silently **not** reported,
even though it's a genuine open redirect. This is very plausibly a
deliberate precision-over-recall choice (the module is literally named
for being "non-following, reproducible"), so I'm flagging it as a
documented limitation to confirm with the gatekeeper rather than
loosening the match myself with no way to test the loosening doesn't
introduce false positives instead.

**Recommended test to add (not added — outside minimal-diff scope
without being able to run it against real target-normalization
behavior):** a target that appends a trailing slash to the reflected
Location, to make this trade-off explicit and regression-visible
either way it's decided.

## 2. `csrf_scanner.py` — honest about its own limits, no bugs found

This is explicitly a heuristic module (module docstring says so up
front) and never claims "CSRF confirmed" — only "protection likely
missing," always `manual_verification_required=True`. That framing is
accurate to what static HTML analysis can actually prove. Token-field
detection regex (`csrf|xsrf|_token|authenticity_token|
requestverificationtoken|anti[-_]?forgery|nonce`) is reasonably broad.
SameSite-cookie mitigation check correctly lowers severity/confidence
rather than suppressing the finding outright (a SameSite cookie
mitigates but doesn't replace a token). Malformed-HTML handling
(csrf_scanner.py:170-176) is a bounded `except Exception: continue`
around `HTMLParser.feed` specifically, not a broad swallow around the
whole request/parse pipeline — this is the *narrow*, correct use of
that pattern (Rule 5 is about broad exception swallowing masking real
failures; this one is scoped to "malformed HTML couldn't be parsed,"
which is itself the correct classification for that condition, not a
false negative in disguise).

**Known, disclosed scope gaps (not bugs):** only same-page, static
`<form method=post>` HTML is inspected — JS-rendered forms (SPA
frontends) and non-form state changes (e.g. `fetch()`/XHR POST
without a `<form>` element at all) are invisible to this module.
That's inherent to a scanner with no headless-browser capability, not
something to fix within this file.

**No new tests added here** — existing coverage (token present/absent,
SameSite up/down, GET-form ignored, self-closing inputs, malformed
HTML, non-HTML content-type, prior-results page reuse, dedup across
pages) already exercises every branch I could find in the module.

## 3. `ssrf_scanner.py` — sound design, one real trust boundary to flag

Detection logic is genuinely evidence-based: a UUID-shaped value that
only httpbin.org's `/uuid` endpoint could have generated, checked
against a baseline (to rule out a page that already contains
UUID-shaped content unrelated to any fetch), and reproduced across two
requests to distinguish "target fetched it live" (different UUID each
time → high confidence) from "static echo of a cached/templated value"
(same UUID both times → downgraded to medium/potential). The blind
timing fallback is correctly gated behind "only if content-based
confirmation found nothing" and is *never* promoted past
`confidence="low"` / `manual_verification_required=True`, which is the
right call for a timing-only signal.

**Flag, not a bug in this module's own logic:** this is the one
scanner among the four whose entire detection strategy depends on
correctly reaching a **real, third-party site on the public
internet** (`httpbin.org`) — not something I can substitute with a
local fixture without changing the module's own detection strategy
(the whole point is that only the real httpbin.org can hand back a
fresh UUID / genuine 6-second delay). The module's own safety
boundary is respected (the scanner's HTTP client never itself
connects to httpbin.org — only the *target*, if vulnerable, does) so
this isn't a violation of Ground Rule 3 in the way that "testing
against a real third-party site" normally means. But it does mean:
(a) this module's accuracy is contingent on httpbin.org's continued
availability/behavior, which is out of the project's control, and (b)
I could not build or point to a local fixture that meaningfully
exercises this module's real detection path in Tier 1 either, without
changing the module. Flagging for the gatekeeper to decide whether a
self-hostable OOB collaborator (mentioned as a known trade-off in the
module's own docstring/HANDOFF_ssrf.md) is worth doing, rather than
silently accepting or silently "fixing" this myself.

**No bugs found in the classification logic.** Existing test coverage
(reproducibly-live vs. static-echo, baseline-UUID exclusion, prior-
results endpoint reuse, never-touches-probe-host-directly, no
private/metadata probe values ever constructed) is good. One gap: no
existing test exercises the blind-timing fallback path or a mid-scan
`safe_get` failure (Rule 5) — not added here since simulating the
timing thresholds meaningfully in a mocked test without being able to
run it and confirm the mock's timing actually trips the real
`_TIMING_DELTA_SECONDS`/`_TIMING_MIN_ABSOLUTE_SECONDS` constants would
be exactly the kind of "looks right, unexecuted" risk the shared
preamble warns about — flagging as a Tier-1 TODO instead of writing
an untrustworthy test.

## 4. `idor_scanner.py` — two real accuracy gaps found (both documented in new tests, neither fixed)

This module already does something I want to call out as *more*
careful than the task brief assumed: it explicitly does **not** claim
confirmed cross-tenant IDOR. Its "confirmed" classification means
"anonymous requests get distinct, structurally-similar objects with no
authorization differentiation" — and the finding description says in
plain language "whether these specific objects belong to different
accounts/owners was not verified... manual verification with two
distinct authenticated sessions... is required to confirm this as
exploitable cross-tenant IDOR." That's the honest framing the task's
"specifically test this" note was worried might be missing — it isn't
missing, it's already handled correctly at the finding-description
level.

That said, tracing the classification logic (idor_scanner.py:146-213)
by hand surfaced two real, reasoned-through gaps, both now captured as
executable-when-Tier-1 tests in the new `test_idor_scanner.py`:

**Gap A — control-request failure silently skips soft-404 suppression
(idor_scanner.py:188-192).** If the random-control-ID request itself
times out or otherwise fails, `resp_control` is `None`, and the `if
resp_control is not None and resp_control.status_code == 200:` guard
means the soft-404 suppression check is skipped *entirely* — the
module falls through to `_near_duplicate(resp_a, resp_b)` and the
JSON-key-overlap check with **zero** control evidence. A wildcard-200
app whose control request specifically times out (plausible under real
network conditions — the exact "flaky network" scenario Rule 5 asks
every module to be tested against) can still be classified
`"confirmed"` on the strength of `id=1` vs `id=2` alone. See
`test_control_request_failure_does_not_block_soft_404_from_being_
flagged_confirmed` in the new test file, which documents this as
current (not fixed) behavior. I did not fix this myself: the obvious
fix (downgrade to `"potential"` when `resp_control is None`, and add a
`control_unreachable_count` to `raw_data` so this failure mode is at
least visible in the module's own output) touches the core
classification branch this module's whole confirmed/potential split
depends on, and per the shared preamble I'm not comfortable landing an
unexecuted change to that exact logic — flagging it loudly instead,
the same posture Claude #7's task explicitly calls for on
request-path changes.

**Gap B — 0.5 key-overlap threshold is a plausible false-positive
source against "200 OK + error envelope" APIs (idor_scanner.py:200-
211).** The module only branches on HTTP status code to decide
whether to proceed to JSON comparison (`if resp_a.status_code != 200:
return not_evidence`). Some real APIs (GraphQL-style, or REST APIs
that use a body-level `"success": false` envelope instead of 4xx
status codes) return HTTP 200 for genuine "not found"/"unauthorized"
responses. Two such error-envelope bodies for `id=1` and `id=2` that
happen to share ≥50% of their top-level JSON keys (very plausible —
`{"success": false, "message": ..., "code": ...}`-shaped envelopes
share almost all their keys by construction) could clear the
`overlap >= 0.5` bar and be reported `"confirmed"` even though nothing
sensitive was ever disclosed. In practice this is likely (not
certainly — I can't confirm without Tier 1) caught by
`_near_duplicate(resp_a, resp_b)` first if the two error messages are
similar enough, since the single-digit `1`/`2` in something like
"order 1 not found" falls *below* `_DYNAMIC_RE`'s `\d{6,}` threshold
and so is NOT normalized away, keeping the two message strings close.
But that's incidental protection, not a designed one, and it's exactly
the kind of boundary case the shared preamble says needs real evidence
rather than "I'm confident this would work." Captured as
`test_200_ok_error_envelope_with_overlapping_keys_is_a_known_fp_risk`
— written to assert and record actual behavior once run under Tier 1,
not to assert a predicted outcome.

**Also added (new, not previously existing at all):** determinism
test (`TestIDORScannerDeterminism`, 5 runs against a static mocked
target, asserts identical `(category, title, severity,
verification_status, confidence)` tuples per Rule 4), a network-
failure-path test asserting a connection timeout is counted as
`not_reachable` and never silently folded into "clean scan" (Rule 5),
protected/not-evidence/soft-404/near-duplicate coverage for every
branch in `_probe_template`, and prior-results template-derivation
coverage (including that a `FAILURE`-status prior module is correctly
NOT used as a template source, per `status != ModuleStatus.SUCCESS`
check at idor_scanner.py:131).

## 5. `target_validation.py` (read-only) — SSRF-bypass check

Per the task's explicit instruction to treat any allowlist bypass as a
serious finding: I ran a real, stdlib-only check (no project deps
needed) of Python's `ipaddress` module against known SSRF-bypass IP
encodings, since `_is_blocked_ip` (target_validation.py:117-135) relies
entirely on `ipaddress.ip_address(...).is_private/.is_loopback/etc.`

**`[VERIFIED BY EXECUTION — stdlib only, Python 3.12.3]`:**

```
::ffff:127.0.0.1      -> IPv6Address, is_private=True  (correctly blocked)
::ffff:169.254.169.254 -> IPv6Address, is_private=True  (correctly blocked)
0177.0.0.1, 2130706433, 0x7f000001, 127.1
                       -> all raise ValueError from ip_address()
                          (correctly fall through to the domain-format
                          regex, which also rejects them -- no bypass)
```

No bypass found **on Python 3.12.3, the only interpreter available in
this sandbox.** I flag, rather than assert as safe, that IPv4-mapped
IPv6 address classification in the stdlib `ipaddress` module is
exactly the kind of thing that has changed across Python versions
historically, and this project's `pyproject.toml` declares
`requires-python = ">=3.11"` — a wider range than what I could test.
**Recommendation for the gatekeeper / whoever owns
`target_validation.py`:** add `::ffff:127.0.0.1` and
`::ffff:169.254.169.254` as explicit, permanent regression cases in
`test_target_validation.py` (not currently present — I checked), and
confirm the same "correctly blocked" result on whatever exact Python
patch version actually ships in production/CI, not just 3.12.3. I did
not add this test myself since `test_target_validation.py` is outside
my owned file list (`target_validation.py` is explicitly read-only for
me) — flagging per Ground Rule 1 rather than editing it.

## Rule 6 accuracy table

Per shared preamble Rule 6. **All rows are Tier 2 / reasoned, not
measured** — no live or fixture target was reachable in this sandbox,
so true/false-positive/negative *counts* are not something I can
honestly report as numbers without fabricating confidence (Rule 7).
Reporting qualitatively instead, with a pointer to the specific
reasoned risk in each case:

| Module | Target used | Runs | TP | FP | FN | Non-determinism observed | Silent-failure risk observed |
|---|---|---|---|---|---|---|---|
| `open_redirect_scanner.py` | none (Tier 2, source read only) | 0 executed | not measurable | none found (source read) | 1 reasoned (exact-path-match may miss target-side URL normalization — §1) | not measurable | no — network failures on control/first/repeated all fall through to `continue`, correctly excluding rather than confirming |
| `csrf_scanner.py` | none (Tier 2, source read only) | 0 executed | not measurable | none found (source read) | none found beyond disclosed scope (JS-rendered forms, non-`<form>` state changes — documented limitation, not a bug) | not measurable | no — `safe_get` None and unparseable-HTML both correctly `continue`/skip rather than silently reporting "no vuln" as if fully checked |
| `ssrf_scanner.py` | none (Tier 2, source read only) | 0 executed | not measurable | none found (source read) | none found; blind-timing path untested by new work — §3 | not measurable | no — every `safe_get` None return is checked and short-circuits that specific combo, not the whole module |
| `idor_scanner.py` | none (Tier 2, source read only) | 0 executed | not measurable | 1 reasoned (Gap B, §4 — 200-OK error-envelope key-overlap false positive, plausible but not confirmed) | 1 reasoned (Gap A, §4 — control-request failure silently skips soft-404 suppression) | not measurable | **yes, partially** — Gap A is exactly a silent-degradation pattern: a failed control request doesn't crash or return None for the whole probe, it just quietly loses one of its two false-positive guards |

## What I deliberately did NOT do, and why

- **Did not stand up DVWA/Juice Shop/WebGoat or Claude #8's fixtures.**
  No Docker, no `pip install`, no network egress at all in this
  sandbox (confirmed via failed `pip install` and failed `import
  httpx`). This is a hard environment constraint, not a scoping
  choice.
- **Did not run the new or existing test suites.** `pytest` is not
  importable here either. Every test in the new `test_idor_scanner.py`
  is written to the same convention as the three existing scanner test
  files and is ready for a Tier 1 pass, but is unverified.
- **Did not edit any of the four owned `.py` scanner modules.** Every
  issue found (open_redirect's exact-path trade-off, idor's two gaps)
  is a change to detection/classification logic that I have no way to
  verify doesn't introduce a *new* false positive or false negative
  without being able to run it — landing an unexecuted change to
  exactly the code whose accuracy is the point of this task felt like
  the wrong trade, so these are flagged findings with concrete
  reasoning and a documenting test each, not silent fixes.
- **Did not edit `target_validation.py`** — explicitly read-only per
  the task. Findings there are a flagged recommendation only (§5).
- **Did not touch `base.py`, `http_client.py`, or any file outside my
  owned list**, including where I noticed things worth flagging (e.g.
  `safe_get`'s None-on-any-failure design is shared infrastructure all
  four of my modules depend on, and none of the four currently
  distinguish "target said no" from "we couldn't tell" in their raw
  summary counts beyond what idor_scanner already does with
  `not_reachable_count` — csrf/ssrf/open_redirect don't surface an
  equivalent counter). Flagging this as a cross-cutting observation for
  the gatekeeper rather than editing shared or out-of-scope files.
- **Did not attempt to "fix" the httpbin.org dependency in
  `ssrf_scanner.py`** (§3) — that's a design decision with real
  trade-offs on both sides (self-hosted OOB infra vs. depending on a
  public third party), not something to change unilaterally inside an
  accuracy-testing task.

## Cross-cutting issues for the gatekeeper

1. `target_validation.py`'s IPv4-mapped-IPv6 handling should get an
   explicit regression test and be confirmed correct on whatever exact
   Python version ships to production, not just 3.12.3 (§5).
2. None of my four modules currently respect `context.auth_headers` /
   `context.auth_cookies` / `context.rate_limiter` — this is
   explicitly Claude #7's task/file list (`base.py`,
   `http_client.py`, every scanner's request code), not mine, but it's
   worth the gatekeeper noting that an authenticated-only IDOR/CSRF/
   SSRF/open-redirect surface is currently entirely unreachable by
   these four modules until that lands.
3. `idor_scanner.py`'s Gap A (silent soft-404-control-skip-on-failure)
   is the single highest-priority item in this handoff — it's a
   genuine silent-degradation-under-network-failure pattern, which is
   precisely what Ground Rule 5 asks every Claude to hunt for.
