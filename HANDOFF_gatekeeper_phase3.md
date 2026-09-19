# HANDOFF: Gatekeeper — Phase 3 (Final Integration Pass)

**TIER 2** for both fixes below — same constraint as every phase before this
(`import httpx` / `import dns` fail, no network to install them in this
sandbox). Both fixes were built against, and hand-traced through, the actual
delivered Phase 2 source (`idor_scanner.py`, `sensitive_file_scanner.py`,
`wordlists.py`), not written from the abstract description in Claude #3's or
Claude #5's handoffs alone. Where a claim below is backed by real stdlib-only
execution (no httpx/dnspython needed) rather than hand-tracing, it's marked
`[VERIFIED BY EXECUTION — stdlib only]`.

This phase closes out everything the Phase 1 and Phase 2 reports explicitly
deferred as "Phase 3 candidates." It is the last of the two remaining
integration phases (Phase 1 was pre-existing; Phase 2 covered Claude #7/#1/#4
+ packaging). **Claude #9's scope (README/LICENSE/CHANGELOG, PyPI packaging
beyond the one pyproject.toml fix, an authorization gate, `--proxy`) was
never started by anyone in this task pack at any phase** — no handoff, no
code, nothing to integrate. That is called out explicitly in the ship-
readiness summary at the end rather than silently left unmentioned.

## 1. `idor_scanner.py` — Claude #3's two reasoned-not-executed gaps, both fixed

Both were originally flagged (by me, as Claude #3, in Phase 1's
`HANDOFF_claude3_access-control-scanners.md`) as `[REASONED, NOT EXECUTED]`
findings against the module's own classification logic — not delivered as
code at the time, per that task's scope (accuracy testing/reporting, not
required to ship a fix). Implemented now, against the real Phase-2-integrated
source:

**Gap A — control-request failure no longer silently skips soft-404
suppression.** Previously, if the random-control-ID request timed out (or
any other `safe_get` failure), the soft-404 check was skipped entirely with
no trace of that having happened — classification fell straight through to
the near-duplicate/JSON-overlap checks as if the control had cleanly run and
found nothing. Fixed: `_probe_template` now tracks `control_unreachable`
explicitly. When the JSON-key-overlap evidence would otherwise clear the
"confirmed" bar but the control was unreachable, the finding is downgraded
to `"potential"` with an explicit `control_unreachable_cannot_rule_out_
soft_404` reason, both in the finding's own description and in a new
`raw_data["control_unreachable_downgrade_count"]` field — so a scan where
this happened repeatedly is now visible in the report, not silently
indistinguishable from a scan where the control genuinely ran and found
nothing.

**Gap B — 200-OK generic error envelopes no longer clear the "confirmed"
bar on key-overlap alone.** Added `_looks_like_generic_envelope()`: a small
(≤4 keys) JSON object whose keys are *entirely* drawn from a conservative
marker set (`success`/`error`/`errors`/`message`/`msg`/`code`/`status`/`ok`/
`detail`/`id`) is now recognized as more likely to be a "not found"/
"unauthorized" body delivered over HTTP 200 than a real disclosed object.
When both compared objects look like this, the finding is downgraded to
`"potential"` (`generic_error_envelope_shape` reason) instead of
`"confirmed"`, with a matching `raw_data["generic_envelope_downgrade_count"]`.
Deliberately conservative: any object with a substantive field name (`name`,
`total`, `customer_name`, anything outside the marker set) or more than 4
keys is completely untouched by this check — a new regression test
(`test_real_looking_objects_with_overlapping_keys_are_still_confirmed`)
confirms a genuine 5-key disclosed object still reaches `"confirmed"`
exactly as before.

**A real trap avoided, found while building the regression test, not
assumed:** the original Phase-1 test fixture for Gap B (`"order 1 not
found"` vs. `"order 2 not found"`, differing only by a single digit) turns
out to already be suppressed by the *existing* `_near_duplicate` similarity
check before ever reaching the JSON-overlap/envelope logic at all —
confirmed directly with a standalone `SequenceMatcher` check
(`length_ratio=1.0, similarity=0.984`, both comfortably past the module's
0.90 bar) **[VERIFIED BY EXECUTION — stdlib only]**, matching what Phase 1's
own handoff had already guessed ("likely caught by `_near_duplicate`... but
that's incidental, not designed"). Since that fixture can't actually
exercise the new envelope check, I built a second fixture with genuinely
different wording (two full sentences, different HTTP status embedded in
each message) and confirmed — again by direct execution, not assumption —
that it clears the `_near_duplicate` bar (`length_ratio=0.937,
similarity=0.642`, well under 0.90) while still being classifiable as a
generic envelope. That second fixture is the one the new regression test
actually exercises the envelope-downgrade logic with; the original
near-identical fixture is kept as its own separate test confirming the
*existing* `_near_duplicate` protection still works exactly as before.

**Tests:** rewrote the two Phase-1 tests that had explicitly documented
these gaps as *known-unfixed* behavior (their assertions asserted the old,
buggy outcome on purpose, as a "gatekeeper decide" flag) to now assert the
fixed behavior instead, plus two new tests (near-duplicate-still-catches-it,
real-object-not-suppressed). All **[REASONED, NOT EXECUTED against real
httpx]** except the `SequenceMatcher` similarity numbers, which are real.

## 2. `sensitive_file_scanner.py` / `wordlists.py` — Claude #5's confirmed dead-wordlist-entry gap, fixed

Claude #5 (Phase 1, read-only accuracy review) found and clearly documented,
but did not fix: `wordlists.py`'s `SENSITIVE_FILES` includes `.git/index`
and `.git/COMMIT_EDITMSG`, but `_validate_content`'s `.git/`-prefixed branch
only has validators for `.git/config`, `.git/HEAD`, and `.git/logs/HEAD` —
anything else falls through to `return None` unconditionally. A genuinely
exposed `.git/index` (a real, structured binary file with a distinctive
4-byte `DIRC` magic header) could never become a `confirmed` finding, no
matter what the target returned — a true positive silently discarded every
time, by construction, not by chance.

Fixed by following Claude #5's own explicitly-offered recommendation
("either add validators... or remove the two entries... it should say so"):

- **`.git/index`**: added a real validator — `prefix.startswith("DIRC")`,
  same pattern already used for the existing `.zip`/`.gz` binary-signature
  checks (which also handle the fact that `CappedResponse.text` is a
  *decoded* string, not raw bytes — confirmed directly
  **[VERIFIED BY EXECUTION — stdlib only]** that the 4-byte ASCII `DIRC`
  magic round-trips unchanged through a UTF-8 encode/decode regardless of
  what non-ASCII binary bytes follow it, the same reasoning already
  documented for the gzip magic check).
- **`.git/COMMIT_EDITMSG`**: removed from `SENSITIVE_FILES` entirely, per
  Claude #5's own hedge that arbitrary free-text commit messages have no
  reliable structural signature to check (unlike `.gitignore`, which
  already had an explicit "cannot be authenticated by filename alone"
  comment before this fix) — kept in that same documented-scope-out
  tradition rather than shipping a byte-signature check with nothing real
  to check against. This also means the module now spends one fewer
  request per scan on a path that could never produce a confirmed finding.

**Tests:** 3 new tests in `test_sensitive_file_scanner.py` — a real-looking
`.git/index` binary body is confirmed; an HTML soft-404 served at the same
path is correctly *not* confirmed (guards against the new validator being
too permissive); and a request-log assertion that `.git/COMMIT_EDITMSG` is
no longer probed at all. The DIRC-prefix round-trip claim above was verified
directly by execution before the test was written, not assumed.
**[REASONED, NOT EXECUTED against real httpx]** for the rest of the test
logic.

## What Phase 3 deliberately did NOT do

- **Claude #5's §3 (cross-module `safe_get` `None`-as-"not found" ambiguity)**
  — explicitly flagged by Claude #5 as "bigger... nobody's individual
  file-scope responsibility to fix alone," and correctly so: a real fix
  needs a `ModuleStatus.PARTIAL`-equivalent (or similar) that `base.py`,
  every one of the ~17 HTTP-based scanners, and the orchestrator that
  consumes `ModuleResult` would all need to agree on and handle
  consistently. That's a cross-cutting design change to the module
  contract itself, not a same-shape-as-everything-else file-scope patch —
  attempting it unexecuted, this late in the pack, with no Tier 1
  verification available anywhere in this session, is exactly the kind of
  "looks right without execution" risk the shared preamble warns against.
  **Recommend this as the first item in a dedicated follow-up round**, not
  something to fold into a phase that's meant to be closing the pack out.
- **Claude #9's entire scope** — README/LICENSE/CHANGELOG, PyPI packaging
  beyond the one `pyproject.toml` bug fixed in Phase 2, an authorization
  gate, `--proxy`. There is no handoff, no partial work, nothing to
  integrate here — this was never started by anyone in any phase of this
  task pack. Flagging plainly rather than either fabricating it under time
  pressure or letting it go unmentioned in a "phase 3 of 3" report that
  might otherwise read as complete.
- **A real Tier 1 pytest run of anything in this pack, at any phase.**
  Every phase of this entire integration effort has been Tier 2 for
  everything except the handful of specific claims marked `[VERIFIED BY
  EXECUTION — stdlib only]` throughout (this phase's two `SequenceMatcher`/
  DIRC-encoding checks, Phase 2's `RateLimiter`/`ast`-based structural
  checks and its Tier-1-verified `pyproject.toml` fix). **No scanner
  module's actual runtime behavior against real httpx has been executed
  anywhere in this task pack.** This is the single most important line in
  this entire report and is repeated here deliberately rather than only in
  the sections above.

## Full compile verification performed this phase

- `python3 -m compileall .` over the entire tree post-Phase-3: **clean,
  zero errors.**
- `python3 -c "import tomllib; tomllib.load(...)"` on `pyproject.toml`:
  unaffected by this phase (not touched), still valid (re-confirmed).
- Confirmed via `grep`/direct read that no other file in the tree
  references `.git/COMMIT_EDITMSG` or asserts a hardcoded `SENSITIVE_FILES`
  length that this change would silently break.

## Ship-readiness summary (all 3 phases)

**Genuinely Tier 1 / real-execution-verified, anywhere in this whole task
pack:**
- `pyproject.toml`'s flat-layout packaging fix (Phase 2) — the actual
  `setuptools.build_meta` code path `pip install -e .` uses, run twice
  (with/without the fix) against this project's real file layout.
- A handful of narrow, stdlib-only claims scattered through Phases 2 and 3
  (RateLimiter timing, `ast`-based structural wiring checks, `SequenceMatcher`
  similarity numbers, DIRC byte-encoding round-trip) — each real, none of
  them a substitute for running the actual scanner modules against real
  httpx.

**Everything else — every scanner module's actual detection/classification
logic, all 17 scanners' `--auth-config`/`--rate-limit` wiring, every fix in
this phase and Phase 2 — is Tier 2: hand-traced against real source, in
several cases cross-checked with isolated stdlib-only execution of the
*specific piece of logic* in question, but never run as the actual module
against a real or mocked httpx client, because no sandbox in this entire
task pack had network access to install httpx/dnspython/pydantic.**

**Before this is trusted in production, in priority order:**
1. `pip install -e .[cli]` for real (now unblocked) followed by
   `pytest tests/unit/` in full, in a networked environment.
2. The four items Claude #7's own handoff already listed as outstanding
   (real outbound auth-header assertion against a mock transport; a live
   authenticated-only fixture endpoint; an end-to-end `--rate-limit` timing
   test; httpx's actual header-merge behavior on this project's pinned
   version) — still outstanding, unchanged by Phases 2 or 3.
3. Claude #5's §3 (cross-module silent-`None` ambiguity) as a dedicated,
   properly-scoped follow-up — not attempted here, for the reasons above.
4. A decision on Claude #9's scope: is it in scope for a future round, or
   explicitly out of scope for this project's current milestone? Nobody in
   this task pack has made that call; it isn't this gatekeeper's call to
   make unilaterally either.

This closes the "remaining integration tasks" scope as divided into two
phases. Phase 2's file and this Phase 3 file, together with Phase 1's,
are the complete record of what was actually built, what was verified how,
and what is explicitly still outstanding.
