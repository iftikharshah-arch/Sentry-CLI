# HANDOFF: Gatekeeper — Phase 1 (Intake & Mechanical Integration)

**TIER 2** in this environment — no outbound network access, so
`pip install -e .[cli]` cannot be verified here either. Everything in
this phase is structural (file placement, `py_compile`, diff review),
not a real pytest run. That re-run is still required from a Tier 1
environment before anything in this pack ships — this phase does not
change that requirement, it just makes sure there's one coherent
tree for that Tier 1 pass to run against.

This phase intentionally does **not** attempt to fix anything new. It
only integrates what was **actually delivered as files** by the 9
parallel Claudes, and checks that the result hangs together
structurally. Fixes that were only *described in prose* (Claude #1,
#4, #5, #7's recommendations; Claude #9's task, never delivered at
all) are Phase 2's job, not this one's — mixing "apply what's given"
with "invent what's missing" in one pass would make it harder to tell
which changes came from a Claude who tested something directly vs.
which came from the gatekeeper reasoning from a handoff's prose.

## What was integrated this phase

| From | Files | Diff size | Notes |
|---|---|---|---|
| Claude #8 | `app/cli/main.py` | 57 lines changed | true skip-before-run wiring |
| Claude #8 | `app/engine/runner.py` | 76 lines changed | `modules_to_run` param added to `run_scan` |
| Claude #8 | `tests/unit/test_runner_module_selection.py` | new | — |
| Claude #8 | `tests/fixtures/**` (sqli, xss, command_injection, xxe + hardened counterparts, `common.py`, `run_smoke_tests.py`, `README.md`) | new | stdlib-only shared ground-truth targets |
| Claude #8 | `docker/docker-compose.test-targets.yml`, `docker/test-targets/hardened-baseline/**` | new | Tier-1 Docker path |
| Claude #8 | `TEST_TARGETS.md` | new | documents each fixture's exact vuln + path + expected finding |
| Claude #2 | `app/engine/scanners/ssti_scanner.py` | 79 lines changed | see Phase 1 spot-check below |
| Claude #2 | `app/engine/scanners/xxe_scanner.py` | 48 lines changed | see below |
| Claude #2 | `app/engine/scanners/insecure_deserialization_scanner.py` | **0 lines — byte-identical to baseline** | intentional; handoff explicitly states "no source change, verified existing behavior is already correct" (see §3 of their handoff) — confirmed this isn't an accidental no-op upload |
| Claude #2 | `tests/unit/test_ssti_scanner.py`, `test_xxe_scanner.py`, `test_insecure_deserialization_scanner.py` | new (all 3) | |
| Claude #6 | `app/services/cve_intelligence/version_matching.py` | 55 lines changed | |
| Claude #6 | `tests/unit/test_version_matching.py` | 32 lines changed (pre-existing file, modified) | |
| Claude #6 | `tests/unit/test_email_security_scanner.py` | 57 lines changed (pre-existing file, modified) | |
| Claude #3 | `tests/unit/test_idor_scanner.py` | new | **No scanner source file was delivered by #3** — see "Open item" below |
| All 9 + prompt pack | `HANDOFF_claude{1,2,3,4,5,6,7,8}_*.md`, the task pack itself | copied to repo root | for traceability, matching this project's existing convention of keeping handoffs in-tree |

All diffs are preserved separately (not just applied) for audit —
available on request if you want to review any single file's exact
change in isolation rather than the merged tree.

## Structural verification performed

- `python3 -m py_compile` over every `.py` file under `app/` and
  `tests/` post-merge: **clean, zero errors.** This catches syntax
  errors and bad merges; it does **not** catch logic bugs, import-time
  failures from missing packages (this sandbox has none of `httpx`/
  `dnspython`/`pydantic`/`typer`/`rich` installed either), or test
  failures. Tier 1 re-run is still required.
- Confirmed the one shared-file risk flagged by both #7 and #8
  (`app/engine/scanners/base.py`) is a non-issue: **both independently
  concluded zero edits were needed there** — #7 because the fields it
  needed (`auth_headers`/`auth_cookies`/`rate_limiter`) already existed
  from a prior round, #8 because `resolve_modules()` was already a
  correct pure function and the fix belonged entirely in
  `runner.py`/`main.py`. No merge conflict, nothing to reconcile.
- Confirmed Claude #8's out-of-list edit to `app/cli/main.py` (not in
  their originally assigned file list; they flagged this themselves in
  their handoff) doesn't collide with anything Claude #7 described
  touching — #7's changes are entirely inside `http_client.py` and the
  17 individual scanner modules' request calls, never `main.py`'s
  `_run()` function that #8 modified.

## Open items carried into Phase 2

1. **Claude #7's `http_client.py` + 17-scanner wiring was never
   delivered as files** — only described in prose in
   `HANDOFF_claude7_auth_rate_limit.md`, in enough procedural detail
   to implement, but not as an actual diff/zip. Phase 2 will implement
   this from that spec, clearly marked as gatekeeper-authored-from-
   handoff rather than delivered-and-verified by Claude #7 directly.
2. **Claude #1's two confirmed false-negative fixes** (SQLi
   boolean-based/content-only detection gap; XSS attribute-context
   payload gap) and their **silent-failure fix**
   (`probes_tested`/`marker_probes_sent` counting attempts instead of
   answers) were reported as bugs with direct evidence, not
   implemented as code. Same for **Claude #4's** confirmed
   `dns_scanner.py` bug (blanket `except Exception` collapsing
   "resolver never answered" into "domain has no records"). Phase 2
   will fix these against the actual source now in this tree.
3. **Claude #3 deliberately did not modify any of the four scanners**
   (`open_redirect_scanner.py`, `csrf_scanner.py`, `ssrf_scanner.py`,
   `idor_scanner.py`) — confirmed by their handoff's explicit "Did NOT
   modify any of the four scanner `.py` files themselves." They found
   two real, reasoned-through (not Tier-1-confirmed) gaps in
   `idor_scanner.py` and deliberately left them unfixed rather than
   land an unexecuted change to core classification logic: (a) a
   control-request failure (timeout) silently skips soft-404
   suppression and can let a wildcard-200 app get misclassified
   `"confirmed"` off `id=1` vs `id=2` alone with zero control evidence;
   (b) the 0.5 JSON-key-overlap threshold is a plausible false-positive
   source against APIs that return HTTP 200 with a body-level error
   envelope. Both are captured as tests documenting *current* (not
   fixed) behavior in the delivered `test_idor_scanner.py`, so those
   two tests are expected to encode today's behavior, not a future fix
   — worth fixing in Phase 2 alongside #1/#4's confirmed bugs, same
   "downgrade to lower confidence + surface the failure in raw_data"
   pattern as #1's silent-failure recommendation.
4. **Claude #5 made no code changes** (recon/fingerprinting scanners)
   — found one confirmed false-negative (`sensitive_file_scanner.py`
   wordlist/validator mismatch — some wordlist entries can structurally
   never produce a `confirmed` finding) and one cross-module design
   note (silent-failure risk in `safe_get`'s `None`-return handling,
   shared with the #1/#4 pattern). Candidate for Phase 2.
5. **Claude #9 (packaging/README/auth-gate/`--proxy`) was never run at
   all** — no handoff, no files. This was flagged in my first pass
   over the original project too (missing README/LICENSE, no
   PyPI/binary distribution, no authorization gate). Not blocking for
   an accuracy-focused Phase 2/3, but should be named explicitly as
   still-outstanding rather than silently dropped.
6. **The `pyproject.toml` flat-layout packaging bug** — flagged
   independently by Claude #1 and Claude #4 (`pip install -e .` fails:
   "Multiple top-level packages discovered in a flat-layout") — has no
   owner among what was delivered (nominally Claude #9's file, who
   never ran). Every Tier-2 determination across all 9 handoffs may
   partly be an artifact of this bug rather than pure lack-of-network —
   worth fixing early in Phase 2 since it's small and unblocks
   accurate tiering for whoever does the real Tier 1 re-run.

## What Phase 2 will do

Implement, against the now-integrated tree, the concretely-specified
but undelivered fixes: #7's auth/rate-limit wiring, #1's SQLi/XSS/
command-injection accuracy fixes, #4's `dns_scanner.py` fix, and the
`pyproject.toml` packaging fix — each clearly attributed to the
handoff it's implementing, with its own verification notes (source-
level / structural, since this sandbox is Tier 2 same as most of the
9 were).
