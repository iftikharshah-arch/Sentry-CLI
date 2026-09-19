# HANDOFF: Gatekeeper — Phase 2 (Implementing Described-But-Undelivered Fixes)

**TIER 2** for everything scanner/httpx-related (confirmed: `pip install
httpx` fails here with "No matching distribution found" — no network,
same constraint essentially every one of the 9 Claudes hit). **TIER 1 for
the `pyproject.toml` fix specifically** — `setuptools` itself is
pre-installed in this sandbox with no network needed, so that fix was
reproduced and verified by real execution, before/after, against the
actual `setuptools.build_meta` code path `pip install -e .` uses. Details
below.

This phase implements the fixes that were fully specified — either in
prose (Claude #7) or as directly-reproduced, evidence-backed bug reports
(Claude #1, #4) — but never delivered as an actual diff. Everything here
is gatekeeper-authored against the Phase-1-integrated tree, clearly
attributed to whichever handoff supplied the evidence/spec, not
represented as delivered-and-verified by that Claude directly.

## 1. Claude #7's `--auth-config` / `--rate-limit` wiring — implemented

Rewrote `app/engine/scanners/http_client.py` per the handoff's spec:
- `throttle(context)` — awaits `context.rate_limiter.acquire()` when set.
- `safe_get(..., context=...)` — calls `throttle()` internally.
- `determine_base_url(..., context=...)` — forwards to `safe_get`.
- `make_client(context)` — applies `context.auth_headers`/`auth_cookies`
  as httpx client *defaults*.

Threaded `context` through all **17** HTTP-based scanners, matching the
handoff's exact file list and its `idor_scanner.py` exception (bare
`make_client()`, no auth, but `context` still threaded through for
rate-limiting — anonymity is that module's whole methodology, per its own
docstring). The trickier files with helper functions outside `run()`'s
scope needed hand-edits, not mechanical find/replace:
- `command_injection_scanner.py` — 5 `safe_get` call sites.
- `insecure_deserialization_scanner.py` — `_handle_java`/`_handle_php`
  both gained a `context` parameter.
- `ssrf_scanner.py` — `_confirm_content_reflection`/`_timing_indicator`
  both gained a `context` parameter.
- `security_header_scanner.py` — `_check_cors` gained a `context`
  parameter.
- `xxe_scanner.py` — its own local `_safe_post`/`_probe_endpoint` both
  gained a `context` parameter; `_safe_post` now calls `throttle()`
  directly (it doesn't go through `safe_get`).
- `http_method_scanner.py` — doesn't use `safe_get` at all (needs raw
  OPTIONS/TRACE verbs); calls `throttle(context)` directly at both its
  raw `client.request(...)` call sites instead.

Confirmed the 5 scanners Claude #7 flagged as out-of-scope
(`port_scanner.py`, `dns_scanner.py`, `service_scanner.py`,
`tls_scanner.py`, `email_security_scanner.py`) genuinely have zero
`http_client` usage — `grep -c "http_client\|safe_get\|make_client"`
returned 0 for all 5.

**A real regression risk found and fixed along the way, not part of the
original spec:** 16 existing test files monkeypatch `make_client` with a
**zero-argument** lambda (`lambda: httpx.AsyncClient(...)`). Every one of
those would have broken the instant any scanner started calling
`make_client(context)` instead of bare `make_client()` — a
correct-per-spec source change that would have silently broken 16 test
files' mocking without a single source-level error, since Python doesn't
complain about an unused extra positional argument until the call
actually happens at runtime (Tier 1 only). Found by reading the delivered
test suite's `make_client` monkeypatch pattern before assuming Phase 2's
wiring was complete; fixed by widening those lambdas to
`lambda *_a, **_kw: ...` in all 16 files (`test_idor_scanner.py`
deliberately excluded — `idor_scanner.py` still calls bare
`make_client()`, so its existing zero-arg lambda is still correct).

**Tests added** (`tests/unit/test_http_client_context.py`,
`tests/unit/test_scanner_context_wiring.py`), following the exact
mirrored-logic / structural-check pattern Claude #7's own handoff
established for this identical Tier-2 constraint:
- `test_http_client_context.py`: **[VERIFIED BY EXECUTION]** — real
  `RateLimiter`/`ScanContext` (pure stdlib, import cleanly here), a
  mirrored copy of `throttle()`'s body and `make_client()`'s kwargs-
  derivation logic (the parts that don't need httpx). Ran directly via
  a standalone runner (pytest isn't installed here either): **8/8
  assertions passed**, including a real timing check confirming
  `throttle()` actually paces requests (3 calls at 10rps took ~0.2s, not
  ~0s) rather than being a silent no-op — which is the exact bug this
  phase fixes.
- `test_scanner_context_wiring.py`: **[VERIFIED BY EXECUTION]** of the
  check logic itself — uses Python's `ast` module (not regex, to avoid
  false-pass/false-fail traps) to assert every `make_client`/`safe_get`/
  `_safe_post` call site across all 17 scanners passes `context=`, that
  `idor_scanner.py` is the one confirmed exception, and that
  `http_method_scanner.py` calls `throttle(context)` directly at 2+
  sites. Ran directly: **40/40 structural checks passed** against the
  real source in this tree.

Neither test can prove the wiring is *behaviorally* correct against real
httpx (e.g. that `httpx.AsyncClient(headers=..., cookies=...)` really
merges rather than overwrites per-request headers on this project's
pinned httpx==0.27.2) — that's standard, well-documented httpx behavior,
asserted in comments throughout `http_client.py`, but genuinely
unexecuted in every sandbox this whole task pack has run in so far. Both
test files' own docstrings say this explicitly. **Tier 1 re-run required
before this is trusted in production.**

## 2. Claude #1's three confirmed injection-scanner bugs — implemented

All three were reported with direct, reproduced evidence against a real
fixture server, not implemented. Fixed against the actual source Claude
#1 tested against:

**a) SQLi boolean-based false negative.** Added
`_boolean_differential_indicator()` to `sqli_scanner.py`: a distinct
TRUE/FALSE probe pair (`1' OR '1'='1'` / `1' AND '1'='2'`), independent
of the existing error-signature path, requiring the TRUE probe to
resemble a control (behaves like a normal lookup), the FALSE probe to
differ from every control (behaves like a lookup for a nonexistent row),
both reproduced on a second request, and TRUE ≠ FALSE. No error string
required. Reported as a new finding category
(`sqli_indicator_boolean_based`) at `confidence="low"` — deliberately
lower than the existing error-based path's `medium`, since content-only
inference is weaker evidence than an explicit database error string.

**b) XSS attribute-context false negative.** Rewrote `xss_scanner.py` to
try two independent payload shapes instead of one: the existing
body-context `<script>...</script>` payload, plus a new attribute-
breakout payload (`"><script>...</script>`) that closes a quoted HTML
attribute value before opening a fresh script element — the exact shape
Claude #1's fixture proved was a real, exploitable XSS that the old
single-shape scanner missed entirely. Each shape gets its own nonce,
contamination check, and reproduction check; a target vulnerable in
either context now produces a finding (`xss_indicator` or
`xss_indicator_attribute_context`).

**c) Silent-failure counting in both modules.** `sqli_scanner.py` and
`command_injection_scanner.py` both now track `probes_answered`
separately from `probes_attempted`/`marker_probes_sent`/
`time_probes_sent` (which were hardcoded/attempt-counted before, not
response-counted). When fewer than half of attempted probes got any
response at all and nothing was confirmed, `verification_status`
downgrades to `"inconclusive_target_unresponsive"` — a target that
silently drops or stalls on injection-shaped requests (a realistic
WAF/rate-limiter behavior, and exactly the scenario most likely to hide
a real vulnerability) is no longer reported identically to a genuinely
clean, fully-tested target.

**Tests:** updated `tests/unit/test_sqli_scanner.py`'s and the shared
`tests/unit/test_sqli_xss_scanners.py`'s existing fixtures/assertions for
the new `raw_data` shape (in particular: a naively-reflecting XSS target
now correctly produces 2 findings, one per context, not 1 — this is the
new coverage working as intended). Added 3 new regression tests to
`test_sqli_xss_scanners.py` (boolean-only injection, unresponsive-target
downgrade) and a new `tests/unit/test_command_injection_scanner.py` (4
tests: marker-confirmed, verbatim-reflection-rejected, unresponsive-
target downgrade, clean-target-not-inconclusive). All **[REASONED, NOT
EXECUTED]** — httpx isn't importable in this sandbox, so these are
logic-traced against the actual source, not run. Tier 1 re-run required.

## 3. Claude #4's confirmed `dns_scanner.py` bug — implemented

Both issues Claude #4 confirmed via real execution (normal resolution
against `anthropic.com`, then the identical code path against a
blackholed RFC 5737 TEST-NET-1 resolver):

**a) Silent-failure fix.** The old `except Exception:
records[record_type] = []` caught `NXDOMAIN`, `NoAnswer`,
`dns.exception.Timeout`, and any unrelated bug identically. Replaced
with separate handling: `NXDOMAIN`/`NoAnswer` are genuine, confirmed
negatives (new `resolution_status` values `"nxdomain"`/`"no_answer"`);
`dns.exception.Timeout`/`NoNameservers`/anything else is a
`"resolver_error"` — explicitly not a confirmed absence. `raw_data` now
carries a `resolution_status` dict (one entry per record type) and a
`resolver_error_count`, and the summary sentence names the distinction
when any lookup didn't get a real answer.

**b) Serial-lookup fix.** The 5 record-type lookups ran one at a time in
a `for` loop (Claude #4 measured 25.5s wall-clock against a blackholed
resolver for this one module alone). Switched to `asyncio.gather` over
all 5 lookups concurrently — a fully-unresponsive resolver now costs
~5s total (one lifetime timeout, in parallel) instead of ~25s serial,
which matters because it directly compounds fix (a) above: the failure
mode that most needs the resolver-error distinction is also the one that
most needs to not stall the rest of the scan.

**Tests:** added 2 new tests to `tests/unit/test_dns_scanner.py`
(timeout-vs-genuine-no-answer distinguished; fully-healthy resolution has
zero resolver errors), monkeypatching `dns.asyncresolver.Resolver.resolve`
directly. **[REASONED, NOT EXECUTED]** — `dnspython` isn't installed in
this sandbox either. Existing `test_ip_target_skips_dns_resolution` is
untouched and still passes (that code path wasn't modified).

## 4. `pyproject.toml` flat-layout packaging bug — implemented, TIER 1 VERIFIED

Flagged independently by Claude #1 and Claude #4 (`pip install -e .`
failing with "Multiple top-level packages discovered in a flat-layout:
['app', 'docker', 'database', 'configuration']"), with no assigned owner
among what was actually delivered. Fixed by adding an explicit
`[tool.setuptools.packages.find]` section scoping discovery to
`app`/`app.*` — `docker/`, `database/`, `configuration/` contain `.py`
files (migration scripts, entrypoint scripts) without an `__init__.py`,
which is enough for setuptools' PEP 420 namespace-package heuristic to
treat them as ambiguous top-level candidates and refuse to guess.

**This is the one fix in this phase actually verified by real execution
of the exact code path `pip install -e .` uses**, not reasoning:
`setuptools` is pre-installed in this sandbox (v68.1.2) and needs no
network to run. Built a minimal copy of the tree (just the top-level
directory names and `.py` file presence, which is all the heuristic
inspects) and called `setuptools.build_meta.prepare_metadata_for_build_wheel`
directly — the actual function `pip` invokes — twice: once against this
fix, once against the original `pyproject.toml` with the fix stripped
back out, on the identical tree. Result:

```
=== WITH FIX ===                          === WITHOUT FIX (original) ===
RETURN CODE: 0                            RETURN CODE: 1
running dist_info                         error: Multiple top-level packages
creating .../egg-info                     discovered in a flat-layout:
...                                       ['app', 'out', 'docker', 'database',
(succeeds)                                'configuration'].
                                           (fails, build refused)
```

This confirms both that the bug was real (reproduced the exact reported
error against this project's actual file layout) and that the fix
resolves it (identical tree, only the `pyproject.toml` content differs).
Genuinely Tier 1 for this one specific fix — the constraint blocking
Tier 1 elsewhere in this task pack was `httpx`/`pydantic`/etc. needing
network to install, not anything about `setuptools` itself.

## What Phase 2 deliberately did NOT do

- Claude #3's two reasoned-not-executed `idor_scanner.py` gaps (control-
  request-timeout mishandling; the 0.5 JSON-key-overlap FP risk) —
  flagged in the Phase 1 report as Phase 3 candidates, not touched here
  to keep this phase scoped to what was promised (Claude #7/#1/#4 +
  packaging).
- Claude #5's `sensitive_file_scanner.py` wordlist/validator mismatch —
  same, deferred to Phase 3.
- Any of Claude #9's never-run scope (README/LICENSE/CHANGELOG, PyPI
  packaging beyond this one bug fix, authorization gate, `--proxy`).
- A real Tier 1 pytest run of anything in this pack. Every scanner-level
  test added or modified in this phase is [REASONED, NOT EXECUTED] except
  the two http_client wiring test files (which mirror/structurally-check
  only the httpx-independent parts) and the pyproject.toml fix (which is
  genuinely Tier 1 verified, as detailed above).

## Full compile/structural verification performed this phase

- `python3 -m py_compile` over every `.py` file under `app/` and
  `tests/` post-Phase-2: **clean, zero errors.**
- `tests/unit/test_http_client_context.py` run standalone: **8/8 passed**
  (real execution).
- `tests/unit/test_scanner_context_wiring.py` run standalone: **40/40
  structural checks passed** (real execution against real source).
- `pyproject.toml` fix: **Tier 1 verified**, before/after, against the
  real `setuptools.build_meta` code path (see §4 above).
- `python3 -c "import tomllib; tomllib.load(...)"`: confirms the edited
  `pyproject.toml` is syntactically valid TOML.

## What Tier 1 must still verify (explicitly not done here)

1. A real `pip install -e .[cli]` (now that the packaging bug is fixed)
   followed by the actual scanner test suite — `pytest tests/unit/` in
   full — against real httpx/dnspython/pydantic, not the structural/
   mirrored checks this phase relied on for everything except item 4.
2. The two SQLi/XSS/command-injection fixture-server-based regression
   tests added this phase, run for real against `httpx.MockTransport`.
3. The two `dns_scanner.py` regression tests, run for real against a
   monkeypatched `dns.asyncresolver.Resolver.resolve`.
4. An actual authenticated-only fixture endpoint (401/403 without
   credentials, 200 with) to confirm `--auth-config` really reaches it
   end-to-end — this was flagged as outstanding in Claude #7's own
   handoff and remains outstanding here; the wiring is now structurally
   complete but has never been exercised against a live httpx client.
