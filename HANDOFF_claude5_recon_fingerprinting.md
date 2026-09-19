# HANDOFF_claude5_recon_fingerprinting.md — Recon/fingerprinting scanner accuracy

**TIER 2** — `pip install -e .[cli] --break-system-packages` fails at the
build-dependency stage (`No matching distribution found for
setuptools>=68` — no PyPI/network access in this sandbox), and
`import httpx` confirms `ModuleNotFoundError`. No scanner module,
fixture server, or test in this repo could be executed. Everything
below is a line-by-line source read plus hand-traced execution of the
existing unit tests against that source, **not** a live run. Every
claim is labeled per the shared preamble:
`[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]` unless noted
otherwise.

I did not build new fixtures or a Docker/stdlib test-target
environment myself (Claude #8 owns that per the task pack). Instead, I
hand-traced this scope's *existing* `tests/unit/test_*.py` files
against the current source line-by-line, since those tests already
encode `httpx.MockTransport` fixtures for exactly this kind of
scenario. This is still Tier 2 evidence — I did not run pytest — but
it's stronger than pure code reading because I checked the test's
claimed assertions against the actual control flow, statement by
statement, rather than reasoning about the module in the abstract.

## Files reviewed (all in scope, none edited outside this list)

`app/engine/scanners/directory_scanner.py`,
`app/engine/scanners/sensitive_file_scanner.py`,
`app/engine/scanners/robots_scanner.py`,
`app/engine/scanners/technology_scanner.py`,
`app/engine/scanners/header_scanner.py`,
`app/engine/scanners/security_header_scanner.py`,
`app/engine/scanners/wordlists.py`,
and their six corresponding files under `tests/unit/`.

**No code changes were made.** Everything below is findings +
recommendations for the gatekeeper, per the "flag rather than
silently expand scope" ground rule — Tier 2 also means I can't safely
verify a fix I can't run, so I'm not attempting speculative patches to
a 5-file shared HTTP path with zero execution capability.

---

## 1. Wildcard/soft-404 handling — the named "classic FP source" — already implemented, and I hand-traced it as correct

Both `directory_scanner.py` and `sensitive_file_scanner.py` already
defend against a server that returns HTTP 200 for every path (the
specific failure mode task 5 named as the one to hunt for):

- Two random-token baseline probes (`vscan-missing-<hex>`) are
  collected before the real wordlist runs.
- A candidate response is only treated as "genuinely distinct" if it
  fails to match *every* baseline on: status code, `Content-Type`,
  body length ratio (≥0.90), and `SequenceMatcher` similarity (≥0.90)
  — with dynamic tokens (hex blobs, long digit runs, the baseline
  token itself) normalized out first via `_DYNAMIC_RE`/
  `_DYNAMIC_TOKEN_RE` so a per-request nonce in the 404 page doesn't
  by itself defeat the similarity check.
- Redirects are compared by `Location` header equality, not by body,
  since a catch-all redirect's body is often empty or irrelevant.

I hand-traced this against three existing tests, statement by
statement:

- `test_suppresses_200_soft_404_for_every_path` — handler returns an
  identical HTML 200 body for every path including the baseline
  probes. `_matches_missing_baseline` compares `checked_count` paths
  each against 2 baselines; all bodies are byte-identical after
  normalization, so `length_ratio == 1.0` and `similarity == 1.0` for
  every comparison → every path suppressed. Traces to
  `suppressed_baseline_matches == checked_count`, `found == []` — 
  matches the assertion. **[REASONED, NOT EXECUTED]**
- `test_suppresses_blanket_403_waf_response` — every path including
  baselines returns 403 with identical body → same logic path,
  `found == []`. Traced correctly. **[REASONED, NOT EXECUTED]**
- `test_catch_all_redirect_is_suppressed` — every path returns 302 to
  `/login` including baselines → status-code branch matches
  (`301/302/303/307/308`), `candidate_location == baseline location`
  (`/login == /login`) → suppressed without needing a body comparison
  at all. Traced correctly. **[REASONED, NOT EXECUTED]**

`sensitive_file_scanner.py`'s `_looks_like_soft_404` is the same
shape (baseline-diff, no status-code/redirect branch since it only
ever considers HTTP 200) and `test_suppresses_200_soft_404_responses`
traces the same way.

**Residual risk I could not rule out without execution:** the
soft-404 comparison requires `Content-Type` to match between candidate
and baseline. A server that fingerprints requests by file extension
and serves a wildcard 200 with a *different* `Content-Type` per
extension (e.g., `text/html` for the baseline probe but
`application/octet-stream` for a `.zip`-suffixed wildcard hit) would
not be suppressed by this check alone. In practice this is caught by
the second layer — `_validate_content`'s magic-byte/structure checks —
since a generic wildcard response won't actually start with `PK\x03\x04`
or contain `ustar` at byte 257, so it still wouldn't become a
confirmed finding. I read this as a real but low-severity gap (defense
in depth already covers it for `sensitive_file_scanner`; the
equivalent for `directory_scanner`'s *listing* check is the
`_directory_listing_evidence` structural requirement, which has the
same "not just body-diff" protection). Flagging for the gatekeeper
rather than asserting it's proven safe, since I have no fixture to
actually generate a per-extension wildcard response and check.
**[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]**

## 2. `sensitive_file_scanner.py` wordlist/validator mismatch — confirmed false-negative source

`wordlists.py`'s `SENSITIVE_FILES` includes `.git/index` and
`.git/COMMIT_EDITMSG`. `_validate_content`'s `.git/`-prefixed branch
only has validators for exactly three paths:

```python
if path.startswith(".git/"):
    if path == ".git/config" and ...: return _Validation(...)
    if path == ".git/HEAD" and ...: return _Validation(...)
    if path == ".git/logs/HEAD" and ...: return _Validation(...)
    return None
```

`.git/index` and `.git/COMMIT_EDITMSG` fall through to `return None`
unconditionally — there is no code path by which either of these two
wordlist entries can ever become a `confirmed` finding, no matter what
the target actually returns. If a target's `.git/index` (a real,
binary Git index file with a very recognizable `DIRC` magic header and
structured entries) is genuinely exposed, this module will probe it,
get a real HTTP 200 with real Git-index content, and then classify it
as `content_unverified` — silently discarding a true positive.

This is exactly the "silently reports no vulnerability instead of
flagging that a check couldn't run" pattern the shared preamble calls
out, except here it's not an exception being swallowed — it's a
wordlist entry that was added but never wired to a validator. I did
not find a comment anywhere explaining this as an intentional
scoping decision (unlike `.gitignore` and generic `.bak`/`.old`/`~`
files, which *do* have an explicit "cannot be authenticated by
filename alone" comment at the bottom of the function). I read this as
an oversight, not a documented tradeoff.

**Recommendation for whoever owns the next pass on this file:** either
add validators (`.git/index` starts with the 4-byte magic `DIRC`;
`.git/COMMIT_EDITMSG` is much harder to authenticate by structure
alone and may genuinely belong in the "can't authenticate by filename"
bucket like `.gitignore` — that one might be a legitimate scope-out,
but it should say so) or remove the two entries from the wordlist so
the module isn't spending two requests per scan on paths it can never
confirm. I did not make this edit myself — no way to verify a byte-
signature check without running it against real Git-index bytes, and
this is exactly the kind of "looks right" edit Tier 2 execution can't
back up. **[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]**

No existing test in `tests/unit/test_sensitive_file_scanner.py`
exercises `.git/index` or `.git/COMMIT_EDITMSG` at all (confirmed via
`grep -n "\.git" tests/unit/test_sensitive_file_scanner.py` — no
matches), so this gap is also untested, not just unfixed.

## 3. Cross-module silent-failure risk: `safe_get`'s `None` return is indistinguishable from "genuinely absent"

`http_client.py`'s `safe_get` catches
`httpx.TimeoutException`/`TransportError`/`HTTPError` and returns
`None` "so scanners treat a failed probe as 'no data,' not a crash" —
this is a deliberate, documented design choice, not a bug in
`http_client.py` itself. But every module in my scope consumes that
`None` the same way it consumes a real "not found" signal:

- `directory_scanner.py`: `response is None` → `"not_observed"` →
  silently skipped, same bucket as a real 404.
- `sensitive_file_scanner.py`: `response is None` →
  `"not_accessible"` → silently skipped, same bucket as a real 404.
- `robots_scanner.py`, `header_scanner.py`, `technology_scanner.py`:
  `response is None` → `"not found"` / `"no headers captured"` / "no
  technologies detected" — all `ModuleStatus.SUCCESS`.
- `security_header_scanner.py`: base request `None` → `"security
  headers not checked"`, `ModuleStatus.SUCCESS`. The CORS sub-check
  (`_check_cors`) independently bails with `return None` (no finding,
  no error surfaced) the moment *either* of its two probe requests
  comes back `None` — so a single transient timeout on the second
  probe silently discards whatever the first probe already showed and
  reports nothing, indistinguishable from "checked, found no CORS
  issue."

`base.py`'s `ModuleStatus` enum only has `SUCCESS`/`FAILURE` — there is
no partial/degraded state a module can report. A target that's
rate-limiting or intermittently dropping connections (very plausible
for the recon-phase probes in this scope, which send tens of requests
per module) can cause a run where most or all probes silently return
`None`, and the module still reports `ModuleStatus.SUCCESS` with a
summary like "0 sensitive file exposure(s)" that reads identically to
a genuinely clean target. This is precisely the false-negative shape
ground rule #5 asks every reviewer to hunt for, just occurring at the
shared HTTP layer rather than inside any one scanner's own logic —
flagging as a cross-cutting issue since fixing it well would mean
either a new `ModuleStatus.PARTIAL` (or similar) that the orchestrator
and every consumer of `ModuleResult` understands, or each module
tracking and surfacing its own None-response count in `raw_data` (some
already do partially — `directory_scanner` and `sensitive_file_scanner`
report `checked_count` but not "how many of those checks got a `None`
back from the network layer specifically" as distinct from "got a real
404"). This is bigger than a single-file fix in my scope and I'm
flagging it for the gatekeeper rather than touching `http_client.py`
or `base.py`, both outside my file list. **[REASONED, NOT EXECUTED —
NEEDS TIER 1 RE-VERIFICATION]**

## 4. Technology fingerprinting — version claims are provenance-gated correctly; hand-traced, no bug found

`technology_scanner.py`'s `_aggregate` only allows `cve_eligible=True`
when `version` is non-`None`, confidence is `"high"`, and
`conflicting_versions` is `False`. Confidence only reaches `"high"`
when two independent source *types* agree, or two distinct body
markers fire — a single `Server:`/`X-Powered-By` header alone can
never exceed `"medium"`. I hand-traced
`test_two_wordpress_markers_raise_confidence` (two distinct
`_BODY_SIGNATURES` entries, `wp-content/` and `wp-includes/`, both
mapping to `("WordPress", "cms")`) and confirmed `body_markers` (a set
of the two distinct `matched_value` strings) reaches length 2,
triggering the `len(body_markers) >= 2` branch → `"high"` — matches
the test's intent. I also traced
`test_generic_csrf_cookie_does_not_claim_django` and
`test_cookie_name_is_exact_not_substring` against `_cookie_names`'s
comma-split-on-lookahead regex and confirmed it only adds a name when
`"="` appears in the pre-`;` segment, so a bare substring match against
the raw header text (which would be a real false-positive risk for
something as generically-named as `csrftoken`) cannot occur — the
signature table's `csrftoken`-style generic names are correctly
excluded from `_COOKIE_SIGNATURES` entirely, not just handled at
match time. No version-claim-without-evidence issue found in this
file. **[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]**

## 5. Security-header summary/count fix (`HANDOFF_cliC_integration.md`) — re-verified present and correct by direct source read

Re-read `_summarize_findings` in the current
`security_header_scanner.py` directly (not trusting the prior
handoff's own claim): it builds its count strictly from
`len(findings)` and a `dict` accumulated by iterating that same list —
there is no second, independently-maintained counter left in the file
that could silently diverge the way the original bug (`missing`-list-
derived count) did. I did not re-execute the prior gatekeeper's
synthetic-`FindingCandidate` reproduction; I confirmed by reading the
function that the fix's structural guarantee (`sum(counts.values()) ==
len(findings)` by construction, since every finding in the loop maps
to exactly one label) still holds in the file as it exists today.
**[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]**

TLS severity table re-verification is Claude #4's file
(`tls_scanner.py`), not in my scope — no coordination conflict arose
since I made no edits touching TLS.

## 6. `robots_scanner.py` and `header_scanner.py` — no findings

Both are inventory-only (`robots_scanner.py` explicitly never emits a
`FindingCandidate`; `header_scanner.py` has no findings concept at
all, only raw header capture), so neither carries the false-positive
risk this task pack is centered on. `robots_scanner.py`'s
`_looks_like_html` guard against a catch-all 200-HTML-everywhere
server returning a fake "valid" robots.txt is correctly checked
*before* treating `user_agent` presence as sufficient — hand-traced
`test_200_html_fallback_is_not_valid_robots` and
`test_plain_text_without_user_agent_is_rejected` against `valid =
bool(directives["user_agents"]) and not _looks_like_html(...)` and
both conditions are independently necessary in the code, matching the
tests. **[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]**

---

## Report table (per shared preamble rule 6)

Every row below is **Tier 2 — no live runs occurred.** "Determinism"
and "Silent-failure risk" columns reflect source-level analysis, not
observed run-to-run variance (which requires execution I don't have).

| Module | Target used | Runs | TP | FP | FN | Non-determinism observed | Silent-failure risk observed |
|---|---|---|---:|---:|---:|---|---|
| directory_scanner | none (Tier 2, no fixture executed) | 0 | — | — | — | Not observed (not run); source shows deterministic given deterministic input | **Yes** — network-level `None` treated identically to a real "not found" (§3) |
| sensitive_file_scanner | none (Tier 2, no fixture executed) | 0 | — | — | — | Not observed (not run) | **Yes** — same §3 issue, plus confirmed dead wordlist entries (§2) that can never produce a TP regardless of target state |
| robots_scanner | none (Tier 2, no fixture executed) | 0 | n/a (no findings emitted by design) | n/a | n/a | Not observed (not run) | Low — worst case reports "not found," never a false vulnerability claim |
| technology_scanner | none (Tier 2, no fixture executed) | 0 | — | — | — | Not observed (not run) | Moderate — `None` base response reports "no technologies detected" identically to a genuinely bare page; no CVE-eligibility false positive found (§4) |
| header_scanner | none (Tier 2, no fixture executed) | 0 | n/a (no findings emitted) | n/a | n/a | Not observed (not run) | Low — raw capture only |
| security_header_scanner | none (Tier 2, no fixture executed) | 0 | — | — | — | Not observed (not run) | **Yes** — `_check_cors` discards both probe observations on a single transient failure (§3); summary/count fix re-confirmed correct (§5) |

I did not fabricate TP/FP/FN counts for a run that didn't happen —
per rule 7, those cells are left as "—" rather than guessed. The
`directory_listing`/`soft-404`/`CORS-reflection` logic paths were
hand-traced against their own unit tests and found correct (§1, §4,
§5, §6), which is evidence the *code* is internally consistent with
its test suite's intent, but is not the same as a TP/FP/FN count
against a live target, so I'm not presenting it as one.

## What I deliberately did NOT do, and why

- **Did not build or run a fixture server.** Claude #8 owns shared
  test-target infrastructure per the task pack; duplicating that
  effort inside my file scope would create exactly the kind of
  redundant one-off environment the shared preamble asks everyone to
  avoid. If Claude #8's fixtures aren't ready before the gatekeeper
  pass, this handoff's §1/§4/§5/§6 conclusions need a real Tier 1 run
  against them before anyone trusts them as more than "internally
  consistent with the existing test suite."
- **Did not edit `wordlists.py` or `sensitive_file_scanner.py`** to
  fix the `.git/index`/`.git/COMMIT_EDITMSG` gap (§2), despite having
  a concrete idea of the fix. A byte-signature check I can't run
  against real Git-index bytes is exactly the "looks right without
  execution" risk the shared preamble warns is worth calling out
  loudly rather than shipping.
- **Did not touch `http_client.py` or `base.py`** for the
  None-response/ModuleStatus issue in §3 — both are outside my file
  list and shared across every scanner in the project; a change there
  needs its own dedicated, cross-cutting pass with Tier 1
  verification across all modules that consume it, not a
  single-scope patch from inside this task.
- **Did not attempt to verify the residual soft-404 content-type edge
  case in §1** beyond reasoning through it — no fixture to generate a
  per-extension wildcard response.
- **Did not re-verify the TLS severity table** (Claude #4's file,
  outside my scope).

## Cross-cutting issues for the gatekeeper

1. **§2 (`.git/index`/`.git/COMMIT_EDITMSG` dead wordlist entries)** —
   small, contained, Tier-1-verifiable fix; low risk to apply once
   someone can test against a real exposed `.git/index`.
2. **§3 (silent `None`-as-"not found" across the shared HTTP layer)**
   — larger, touches `http_client.py`/`base.py`, affects every module
   in the project including Claude #1–4/#6's scopes, not just mine.
   Recommend the gatekeeper decide whether this is in-scope for this
   round or deferred as documented future work, since as written it's
   nobody's individual file-scope responsibility to fix alone.
3. Both issues above compound with Claude #7's `--rate-limit` task:
   once real per-request throttling exists, the *rate* of legitimate
   `safe_get` → `None` results from transient rate-limiting will go up
   for any module (including several in my scope) that fires many
   requests per scan, making §3's blind spot more likely to trigger in
   practice, not less.
