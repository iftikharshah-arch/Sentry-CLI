# HANDOFF_cliD_default_credentials.md — Prompt 5: default-credential testing + shared credentials.py

**TIER 2 for the network-touching half — STATICALLY REVIEWED, NOT
EXECUTED. TIER 1 / EXECUTED for the pure logic half.** See "What was
executed vs. reviewed" below for the exact split; this is not a blanket
claim either way.

## Sandbox check (Step 0)

```
$ python3 -c "import httpx"
ModuleNotFoundError: No module named 'httpx'
$ python3 -c "import pytest"
ModuleNotFoundError: No module named 'pytest'
$ pip install httpx --break-system-packages
ERROR: Could not find a version that satisfies the requirement httpx (from versions: none)
ERROR: No matching distribution found for httpx
```

No network egress, so `httpx`/`pytest` can't be installed here. Per
EFFICIENCY RULES rule 5 ("say so plainly under NOT VERIFIED... don't
spend cycles trying workarounds beyond one reasonable attempt"), one
install attempt was made and this is the result.

## PART A — `app/engine/scanners/credentials.py` (done first, as instructed)

```python
def common_credential_pairs(service: str | None = None) -> list[tuple[str, str]]
```

Stdlib-only, zero I/O, 14 general pairs (admin/admin, admin/password,
admin/'', root/root, root/toor, administrator/administrator,
admin/admin123, admin/12345, admin/letmein, admin/changeme, root/'',
user/user, test/test, guest/guest) plus 3 FTP-priority pairs
(anonymous/anonymous, anonymous/'', ftp/ftp) that are prepended (and
de-duplicated) only when `service="ftp"`. Any other `service` value,
including `None` or an unrecognized string, returns the general list
unchanged — documented in the module docstring as a deliberate choice
per the prompt's "don't invent overly-specific lists you're not
confident about" instruction, not an oversight.

**This signature is final as written above and matches the documented
contract exactly** — no changes from what Prompts 2/8 were told to
stub against. Both should be able to drop the real file in without
adjustment, provided their stub used this exact name/signature/return
type.

## PART B — `app/engine/scanners/default_credential_scanner.py`

**Discovery**: no prior module exposes actual login-page URLs in
`raw_data` (csrf_scanner.py only exposes aggregate counts:
pages_checked/post_forms_seen/forms_flagged — confirmed by reading it
first, as instructed). So this module does its own minimal, bounded
discovery: homepage + a short fixed guess-list (`login`, `admin`,
`wp-login.php`, `administrator`, `signin`, `user/login`) + up to 5 extra
paths pulled from `directory_scanner`'s `raw_data['found']` (same
pattern as csrf_scanner's `_extra_paths_from_prior_results`, reused
here as its own local copy since I don't own csrf_scanner.py). Capped
at `_MAX_PAGES_CHECKED` pages and `_MAX_FORMS_TESTED = 3` forms overall.

**Deliberate import-structure deviation, and why**: `http_client.py`
imports `httpx` unconditionally at module level, so no HTTP-based
module in this codebase can be imported here at all right now — every
prior round's "Tier 2" handoffs already hit this same wall. Rather
than accept "nothing in this file is executable" the way past rounds
mostly have, I split the file the same way `app/cli/auth.py` already
does for the same reason (see that file's own docstring): all the
SAFETY-CRITICAL logic — form parsing, credential-pair categorization,
the cap/stop-on-first-success attempt loop, and the login-success
heuristic — is pure, stdlib-only, dependency-free of `httpx`/
`http_client`, and lives above a clearly marked line in the file.
`httpx`/`http_client`/`get_settings` imports are local to `run()` and
its two network helpers (`_fetch_page`, `_post_login`) only. This let
me actually **execute** real assertions against the logic the prompt
calls out as safety-critical, instead of only reviewing it by eye.

## SAFETY-CRITICAL requirements — how each is met

- **Cap**: `_MAX_ATTEMPTS_PER_FORM = 6` (prompt's suggested 5–8 range,
  midpoint chosen). Enforced by `_attempt_credentials(pairs, cap, ...)`
  slicing `pairs[:cap]` — proven by test (`cap of 6 is enforced: exactly
  6 attempts made, not len(pairs)=7`), not just documented.
- **Stop immediately on first success**: `_attempt_credentials` returns
  the instant `attempt_fn` reports success — proven by test
  (`stops immediately after the 3rd (successful) attempt: exactly 3
  calls made`, plus an explicit check that the trailing pairs were
  never attempted). No further authenticated action is taken after
  (the loop `return`s; `run()` records the finding and moves to the
  next form/page, never revisiting the successful session).
- **Rate limiting**: `attempt_fn` (inside `run()`) checks
  `context.rate_limiter is None` and self-throttles
  `asyncio.sleep(1.5)` only when no limiter is configured; when one
  is configured, `_post_login`'s call to `http_client.throttle(context)`
  (the same shared helper every other module uses) applies it instead
  — no double-throttling.
- **Success detection, not bare status code**: `_login_attempt_succeeded`
  requires either (a) a redirect away from the login page to a URL that
  doesn't itself look like a login/error page, or (b) a cookie that is
  new or changed relative to a pre-attempt baseline snapshot. A bare
  200/re-render is explicitly proven NOT to trigger a false success
  (`identical status/url/cookies is correctly NOT a success (the
  classic re-render trap)`), and a redirect back to `/login?error=1`
  is also proven not to (`a redirect back to a login/error URL is
  correctly NOT a success`). Modeled directly on `app/cli/auth.py`'s
  `check_login_success` reasoning, adapted for having no
  operator-supplied `success_indicator` (this module is guessing
  against an unknown site, not confirming known-good credentials).
- **Hygiene — no attempted password in title/description**: findings
  use `_categorize_pair()` (e.g. "admin-family default",
  "blank-password default") in the user-facing text; the actual pair
  only appears in `raw_data`/`response_evidence`. Proven by test
  (`category text never contains the literal password`).

## What was executed vs. reviewed

**EXECUTED** (`python3 verify_prompt5_default_credentials.py`, plain
asyncio + assert, no pytest/httpx needed — 33/33 assertions passed):
- `common_credential_pairs()` — general list shape, FTP prioritization,
  `service=None`/unknown-service fallback.
- `_categorize_pair()` — all four category branches, plus the hygiene
  check that the literal password never appears in the category text.
- `_extract_login_form()` — real `html.parser`-based parsing: a genuine
  login form (username+password+CSRF token, correctly separated), a
  POST form with no password field (correctly ignored), and a
  GET-method password form (correctly ignored, since only POST forms
  are attempted).
- `_login_attempt_succeeded()` — the re-render false-positive trap,
  redirect-based success, cookie-based success, redirect-to-login-with-
  error (not a success), and a hard 401 with a changed cookie present
  (still not a success).
- `_attempt_credentials()` — cap enforcement and stop-on-first-success,
  against a fake async `attempt_fn`, with call counts asserted directly.

Full output is reproduced at the bottom of this file.

**STATICALLY REVIEWED, NOT EXECUTED** (`httpx` unavailable):
`_fetch_page`, `_post_login`, and `DefaultCredentialScanner.run()`
itself — the actual network POST/GET calls, `make_client`/
`determine_base_url` wiring, and `client.cookies` jar usage. Hand-
traced against `http_client.py` and `xxe_scanner.py`'s `_safe_post`
precedent; a Tier 1 pass with real `httpx` (or against a local Docker
fixture, per this round's "human does exactly one live-target
validation pass" rule) is needed before trusting this half.

## registry.py diff (proposed, not applied — Codex applies at integration)

```diff
--- a/app/engine/scanners/registry.py
+++ b/app/engine/scanners/registry.py
@@
 from app.engine.scanners.command_injection_scanner import CommandInjectionScanner
 from app.engine.scanners.csrf_scanner import CSRFScanner
+from app.engine.scanners.default_credential_scanner import DefaultCredentialScanner
 from app.engine.scanners.directory_scanner import DirectoryScanner
@@
     "insecure_deserialization_scanner",
+    "default_credential_scanner",
 ]
@@
     "insecure_deserialization_scanner": InsecureDeserializationScanner(),
+    "default_credential_scanner": DefaultCredentialScanner(),
 }
```

(Appended at the end of `MODULE_EXECUTION_ORDER`, after
`insecure_deserialization_scanner` — the last of the 23 existing
modules — per this round's "9 new modules appended at the end, order
among them doesn't matter since none depends on another's
`prior_results`" convention. This module does read
`directory_scanner`'s prior results, which is already earlier in the
list, so ordering is correct as proposed.)

## GATEKEEPER NEEDS

- Confirm `credentials.py`'s signature/behavior above is what Prompts
  2 and 8 stubbed against; if either stub's signature differs (e.g. a
  different parameter name or return shape), that stub needs to be
  swapped for this real file, not merged with it.
- A Tier 1 pass (real `httpx` installed) is needed for `_fetch_page`,
  `_post_login`, and `run()` before this module is trusted against a
  live target — see "What was executed vs. reviewed" above.
- The single acknowledged heuristic gap below (stale baseline across a
  form's own attempt sequence) should get a look during the human's
  one live-Docker-rig validation pass, since it's exactly the kind of
  thing that only shows up against a real, slightly-quirky login page.

## KNOWN LIMITATIONS / OBSERVATIONS

- **Stale per-form baseline across its own attempt sequence**: the
  baseline cookie snapshot for a form is taken once (via a fresh GET)
  immediately before that form's attempt loop starts, not re-fetched
  between each of the up-to-6 attempts against it. If an early
  *failed* attempt itself causes some unrelated cookie to rotate (e.g.
  a per-request anti-CSRF cookie, not a session cookie), a later
  attempt could be compared against a now-stale baseline and misread
  as "changed cookie" success. Closing this fully would mean an extra
  GET before every single attempt (up to 6x the request volume per
  form) — not implemented, given this round's compactness constraint;
  flagged explicitly rather than silently accepted.
- **Username-field heuristic is naive**: the first `text`/`email`
  input on the form is treated as the username field. A login form
  with an unrelated `text` input appearing before the real username
  field (e.g. a "search" box embedded in the same `<form>`) would pick
  the wrong field. Not handled — a more robust heuristic (e.g.
  preferring an input whose `name` matches a username-like pattern,
  the way `csrf_scanner`'s token-name regex works) would be a
  reasonable follow-up but adds complexity not clearly justified by
  the target patterns this round is scoped against.
- **One-shot page fetch for discovery**: a login form injected via
  client-side JavaScript (SPA-style) will not be discovered — this
  module only ever looks at the initial HTML response, same limitation
  csrf_scanner.py already documents implicitly (its `_FormParser` has
  the same constraint).
- **Not attempted**: this module does not use `credentials.py`'s
  `service` parameter at all (calls `common_credential_pairs()` with
  no argument) — HTTP login forms have no service-specific default
  worth prioritizing over the general list, consistent with Part A's
  own "don't invent overly-specific lists" stance.

## Full test output

```
$ python3 verify_prompt5_default_credentials.py
ok: general list is non-empty and small (<=15 pairs)
ok: general list contains admin/admin
ok: general list does not prioritize anonymous/anonymous
ok: ftp list prioritizes anonymous/anonymous first
ok: ftp list still contains the general pairs too
ok: service=None returns the same as the general list
ok: unknown service falls back to the general list
ok: blank password categorized correctly
ok: matching username/password categorized correctly
ok: root-only default categorized correctly
ok: admin-family categorized correctly
ok: generic fallback categorized correctly
ok: category text never contains the literal password
ok: login form with password field is discovered
ok: username field detected correctly
ok: password field detected correctly
ok: action URL resolved relative to page URL
ok: CSRF token captured for verbatim replay
ok: username/password fields excluded from other_fields
ok: a POST form with no password field is not treated as a login form
ok: a GET-method form is never treated as a login form
ok: identical status/url/cookies is correctly NOT a success (the classic re-render trap)
ok: redirect away from the login page to a non-login URL is a success
ok: a changed session cookie with no redirect is still a success
ok: a redirect back to a login/error URL is correctly NOT a success
ok: a 401 is never a success even with a changed cookie present
ok: cap of 6 is enforced: exactly 6 attempts made, not len(pairs)=7
ok: no success recorded when every attempt fails
ok: attempts_log has exactly one entry per attempt made
ok: stops immediately after the 3rd (successful) attempt: exactly 3 calls made
ok: does not continue to remaining pairs after success
ok: success evidence carries the exact winning pair
ok: attempts_log length matches the 3 calls actually made, not the cap

33 assertions passed.
```

`python3 -m py_compile app/engine/scanners/credentials.py
app/engine/scanners/default_credential_scanner.py` also passes clean.

## FILES CREATED

- `app/engine/scanners/credentials.py`
- `app/engine/scanners/default_credential_scanner.py`
- `verify_prompt5_default_credentials.py` (repo root — standalone
  script, not wired into `tests/`, per EFFICIENCY RULES rule 2)
- `HANDOFF_cliD_default_credentials.md` (this file)
