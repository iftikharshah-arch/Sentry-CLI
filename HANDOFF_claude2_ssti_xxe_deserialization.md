# HANDOFF_claude2_ssti_xxe_deserialization.md — SSTI / XXE / Insecure Deserialization accuracy pass

**TIER 2 — REASONED, NOT EXECUTED, NEEDS TIER 1 RE-VERIFICATION.**

Step 0 result in this sandbox:

```
$ pip install -e .[cli] --break-system-packages
ERROR: Could not find a version that satisfies the requirement setuptools>=68 (from versions: none)
ERROR: No matching distribution found for setuptools>=68
$ python3 -c "import httpx, dns, pydantic, typer, rich; print('TIER 1')"
ModuleNotFoundError: No module named 'httpx'
```

No outbound network access at all (pip has no index to reach), so `httpx`,
`pytest`, `pytest-asyncio`, `dnspython`, `pydantic`, `typer`, and `rich` are
all unavailable. Every scanner module in this codebase imports `httpx` at
module level via `http_client.py`, so none of the three modules I own can
even be imported here, let alone run against a target. **Every claim below
that isn't explicitly marked `[VERIFIED BY EXECUTION]` is
`[REASONED, NOT EXECUTED]`** — derived from reading the source line-by-line
and hand-tracing control flow, not from an observed pass/fail. None of it
should be trusted as confirmed until a Tier 1 environment runs the test
files this handoff adds.

I also did not have access to Claude #8's shared `tests/fixtures/` /
`docker-compose.test-targets.yml` (this was run as a standalone session
covering only the shared preamble + Claude #2's task, not all 9 in
parallel), so there was no DVWA/Juice Shop/WebGoat instance, and no
stdlib-only fixture server, available to test against even if execution
had been possible. Per the shared preamble's Tier 2 guidance and Claude
#2's own task ("if DVWA/Juice Shop/WebGoat don't have a real instance of
one of these... build a minimal, clearly-labeled deliberately-vulnerable
test fixture yourself and document exactly why"), I did the Tier-2-honest
version of that: I did not create actual fixture server files (no way to
run or prove they behave as documented without execution, and doing so
risks silently duplicating/conflicting with Claude #8's ownership of
`tests/fixtures/`), and instead built and hand-verified `httpx.MockTransport`
based unit tests — the same pattern already established in this repo's
existing scanner tests (`tests/unit/test_ssrf_scanner.py`,
`tests/unit/test_sqli_xss_scanners.py`) — as the Tier-2 stand-in. **This is
explicitly weaker evidence than a live fixture/DVWA run**: MockTransport
proves the module's *logic* does what the test claims for a given
canned response, not that a real vulnerable server would actually produce
that response, nor anything about real network jitter, TCP-level behavior,
or timing. A Tier 1 pass against real targets (or Claude #8's fixtures,
once available) is required before trusting the FP/FN table below as
final.

## Summary

Read `app/engine/scanners/ssti_scanner.py`, `xxe_scanner.py`, and
`insecure_deserialization_scanner.py` line-by-line, plus their shared
dependency `http_client.py` (read-only, not owned by me). Found and fixed
one real accuracy bug in each of the first two modules (both instances of
the exact silent-failure pattern the shared preamble's rule 5 warns about);
found the third module already handles the equivalent failure mode
correctly and made no source changes to it. Wrote a full unit test suite
(unexecuted, Tier 2) for all three modules — previously none of the three
had any tests at all.

## What was changed

### 1. `ssti_scanner.py` — probe network failures were silently indistinguishable from "clean"

**Before:** `safe_get()` returns `None` on any network-level failure
(timeout, connection error, etc. — see `http_client.py`'s own docstring:
"Returns None on any network-level failure rather than raising"). If a
dialect's probe request(s) failed this way, `_evaluated_not_reflected(None,
...)` returned `False`, the loop just `continue`d to the next dialect, and
if *every* dialect failed this way after the two control requests happened
to succeed, the final result was `verification_status: "not_detected"` —
**byte-for-byte identical** to a genuinely clean scan that actually
evaluated every dialect and found nothing. There was no way, from the
module's own output, to tell "we checked all 6 template-engine syntaxes and
none evaluated" from "the network died after the baseline and we never
actually checked any of them." This is precisely the false-negative-via-
swallowed-exception pattern called out in the shared preamble's rule 5.

**Fix:** Track `probe_failed_dialects` separately from "evaluated but not
confirmed." `raw_data` now includes a `probe_failed_dialects` list, and
`verification_status` is `"not_tested_probe_errors"` (not `"not_detected"`)
whenever no dialect confirmed *and* at least one dialect's probe failed at
the network level. The summary text says so explicitly ("this is NOT a
confirmed-clean result for those dialects"). A dialect that *did* fail this
way no longer prevents a genuinely confirmed finding in a different dialect
from being reported (see `test_partial_probe_failure_does_not_block_a_real_finding`).

### 2. `xxe_scanner.py` — same pattern, one layer higher up

**Before:** `_evaluate()` already correctly recorded
`diag["result"] = "incomplete_no_finding"` per-endpoint when the
internal/external POSTs failed after the control POST succeeded — so the
information technically existed. But it was buried in the per-endpoint
`diagnostics` list and never surfaced in `raw_data`'s top-level counters or
in `summary`, the two things a reader actually glances at first. A target
where every endpoint's control POST succeeded but every follow-up POST then
failed would report `"0 endpoint(s)... 0 XXE-related finding(s)"` with no
indication anything was inconclusive.

**Fix:** Added an `endpoints_incomplete_probe` counter to `raw_data`,
computed from the existing `diagnostics` (no new probing logic, purely
surfacing data that was already being computed), and appended a sentence to
`summary` when it's non-zero: "N endpoint(s) had an incomplete probe...
this is not a confirmed-clean result for those endpoints."

### 3. `insecure_deserialization_scanner.py` — no source change; verified existing behavior is already correct

Traced the equivalent failure path here: if the corrupted-replay probe
(`_handle_java`/`_handle_php`) gets `None` or an empty body back from
`safe_get`, the code already falls back to `self._passive_only_finding(...)`
rather than reporting nothing — the magic-byte/grammar-based passive
indicator still gets reported, just without the (unavailable) active
corroboration, and `active_probes` records `"result": "no_response"` so the
gap is visible in `raw_data` too. This is the correct pattern (the same one
I retrofitted into the other two modules) and needed no fix. See
`test_probe_network_failure_degrades_gracefully_to_passive_finding`, which
locks this in.

## What was NOT done, and why

- **No live DVWA/Juice Shop/WebGoat/fixture run.** No Docker, no network,
  and no Claude #8 fixture output available in this standalone session (see
  Step 0 above). All test evidence is MockTransport-based and unexecuted.
- **No physical fixture server file created** (e.g. a small Flask/FastAPI
  app with a real vulnerable XML endpoint), even though Claude #2's task
  permits building one when DVWA/Juice Shop lack a real instance (true for
  all three of SSTI/XXE/deserialization). Building one would have been
  pure unexecuted code with no way to confirm it actually behaves as
  documented, and risks duplicating/conflicting with Claude #8's ownership
  of `tests/fixtures/`. I judged the MockTransport approach (already this
  repo's established pattern for scanner unit tests) as the more honest
  Tier 2 substitute, but this is explicitly flagged as needing a real
  Tier 1 target before the FP/FN numbers below are trusted.
- **Did not unify XXE's single-shot verification with SSTI's
  reproduce-twice requirement.** `ssti_scanner.py` requires the same
  evaluated result on two separate requests before confirming; `xxe_scanner.py`
  confirms off a single request/response triad. This asymmetry means XXE is
  structurally more exposed to a one-off network/backend hiccup producing a
  spurious status-code differential (see
  `test_internal_entity_resolved_with_status_differential_is_medium_confidence`'s
  docstring reasoning, and the `internal_resolved and external_status_differs`
  branch in `_evaluate`). I did not add a second-request reproduction
  requirement to `xxe_scanner.py` — that's a more invasive behavior change
  (extra requests per endpoint, changed finding semantics) than the minimal,
  targeted failure-visibility fix above, and I judged it too risky to make
  unexecuted in Tier 2. **Flagged as a recommendation for the gatekeeper /
  a follow-up pass, not implemented.**
- **Did not resolve a suspected (not proven) XXE false-positive path**: if a
  target's framework echoes the raw request body back verbatim for
  debugging/error-page purposes (a real, if unusual, behavior unrelated to
  entity resolution), the internal-entity canary string would appear in the
  response because it was echoed, not because it was resolved — and
  `_evaluate`'s `internal_resolved` check can't currently distinguish
  "echoed" from "resolved" by itself. I could not construct a definitive
  test for this without a live echo-style target to observe real behavior
  against (see the docstring on
  `test_pure_reflection_without_entity_resolution_produces_no_finding` in
  `tests/unit/test_xxe_scanner.py`, which covers the adjacent, unambiguous
  case instead). **Flagged for Tier 1 verification, not fixed** — a fix
  attempted blind risks either not actually closing the gap or introducing
  a new false negative (e.g. rejecting all reflected content wholesale).
- **Did not add a test for `_content_type_finding`** (the informational,
  zero-severity Content-Type-negotiation finding in
  `insecure_deserialization_scanner.py`) — it's the lowest-risk code path in
  the module (no FP/FN consequence, purely informational) and out of
  primary scope given the effort already spent on the higher-value paths.
- **Did not touch `http_client.py`, `base.py`, or any file outside my
  assigned list.** `http_client.py`'s `safe_get`/`safe_post`-return-`None`-
  on-failure contract is what makes the swallowed-failure pattern possible
  in the first place; I did not change that shared file, only how the two
  modules I own react to receiving `None`. See "Cross-cutting issue for the
  gatekeeper" below.
- **Did not run the actual pytest suite** — impossible in this sandbox
  (see Step 0). The three new test files are written to the same
  conventions as the existing, presumably-passing scanner tests in this
  repo, and were checked with `python3 -m py_compile` (syntax-valid) and by
  hand-tracing every assertion against the source, but that is not the same
  as a green pytest run.

## FP/FN table (per shared preamble rule 6 — TIER 2, unexecuted, see caveats above)

| Module | Target used | Runs | TP (asserted by unexecuted tests) | FP (asserted) | FN (found) | Non-determinism observed | Silent-failure risk observed |
|---|---|---|---|---|---|---|---|
| `ssti_scanner.py` | `httpx.MockTransport` in-process fixture handlers (no live target available — see Step 0) | 5x identical-input sequential calls (design; proves the code path is a pure function of a fixed mock response, not resilience to real network jitter) | 2 scenarios (single-dialect, multi-dialect) | 0 asserted; explicitly guarded: pure reflection, control/product collision, non-reproduced-on-repeat all correctly assert zero findings | **1 found — network-failure-as-"not_detected" — fixed this pass** | Not applicable in the "runs" sense above (see caveat); no code-level source of nondeterminism found in the fixed logic itself | **Yes — found and fixed** |
| `xxe_scanner.py` | Same MockTransport stand-in | Same caveat | 3 scenarios (external-fetch-evidence / internal+status-differential / internal-only) | 0 asserted directly; **1 suspected-but-unproven FP path documented** (echoed-raw-body case, see above) | **1 found — post-control probe failure invisible in summary — fixed this pass** | Same caveat; separately, **structural non-determinism risk flagged** (single-shot verification vs. SSTI's reproduce-twice — not itself observed failing, but architecturally more exposed) | **Yes — found and fixed** |
| `insecure_deserialization_scanner.py` | Same MockTransport stand-in | Same caveat | 4 scenarios (Java+Shiro-name severity bump, PHP, .NET passive-only, pickle passive-only) | 0 asserted; guarded against opaque-cookie and too-short-value misclassification | 0 found | Same caveat; no source of nondeterminism found | **No — already correct** (verified via `test_probe_network_failure_degrades_gracefully_to_passive_finding`) |

## Cross-cutting issue for the gatekeeper

The silent-failure pattern I fixed in `ssti_scanner.py`/`xxe_scanner.py`
comes directly from `http_client.py`'s `safe_get`/`safe_post` contract:
"Returns `None` on any network-level failure rather than raising." That
contract is reasonable (a scanner shouldn't crash the whole run because one
probe timed out), but it puts the burden on **every individual scanner
module** to distinguish "probe ran, found nothing" from "probe never ran"
— and I only checked the 3 modules I own. Given the shared preamble's own
framing of this exact bug class as "one of the most common and dangerous
bugs in scanners like this," I'd flag this for the gatekeeper to spot-check
across Claude #1/#3/#4/#5/#6's modules too, since they all sit on the same
`safe_get` contract and the same failure mode is structurally possible in
any of them. This is a recommendation, not a claim that those modules have
the bug — I did not read their source.

## Files touched

- `app/engine/scanners/ssti_scanner.py` — targeted fix (probe-failure
  visibility), described above.
- `app/engine/scanners/xxe_scanner.py` — targeted fix (probe-failure
  visibility), described above.
- `app/engine/scanners/insecure_deserialization_scanner.py` — **no changes**
  (verified correct as-is).
- `tests/unit/test_ssti_scanner.py` — new, 9 tests.
- `tests/unit/test_xxe_scanner.py` — new, 9 tests.
- `tests/unit/test_insecure_deserialization_scanner.py` — new, 12 tests.

All within my assigned file list (`app/engine/scanners/ssti_scanner.py`,
`xxe_scanner.py`, `insecure_deserialization_scanner.py`, and their tests
under `tests/unit/`). No other files were edited.
