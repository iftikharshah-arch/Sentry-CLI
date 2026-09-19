# HANDOFF: CLI Professionalization Round 2 — Gatekeeper Integration (PARTIAL: 5 of 9)

## Scope of this pass

This is a **partial** round-2 gatekeeper integration. Of the 9 planned
round-2 prompts, **5 have real deliverables and are integrated here**:

| # | Feature | Status |
|---|---|---|
| 1 | Finding fingerprints | **Integrated** |
| 2 | Suppression / baseline | **Integrated** |
| 3 | Authentication | **Integrated** |
| 4 | Rate limiting | **Integrated** |
| 5 | Batch / multi-target scanning | **Integrated** |
| 6 | Rich terminal UX | Not started — no deliverable exists |
| 7 | Markdown + JUnit formatters | Not started — no deliverable exists |
| 8 | Packaging polish (--version, completion, Dockerfile) | Not started |
| 9 | Real pytest suite + CI workflow | Not started |

Whoever picks this up next for prompts 6-9 should treat this zip
(`MERGED_PROJECT_CLI_ROUND2_PARTIAL.zip`) as their new base, the same
way this pass treated `MERGED_PROJECT_CLI_INTEGRATED.zip` as its base.
**`app/cli/formatters/registry.py` was deliberately left untouched** —
no new formatters landed this round (markdown/junit are Prompt 7,
outstanding).

## What was applied from each of the 5

### 1. Fingerprints (`app/cli/fingerprint.py`)

Copied in as-is, with one small fix: `annotate_result`'s return type
annotation said `dict[int, str]` but the implementation (and its own
docstring, and every proposed formatter diff that consumes it) keys by
`str(id(finding))`, not raw `int`. Corrected the annotation to
`dict[str, str]` to match actual behavior — a genuine
docstring/type-hint inconsistency in the original file, not a
behavior change.

Applied all 5 of the handoff's own proposed diffs:
- `json_formatter.py`: each finding gains a `"fingerprint"` key;
  `SCHEMA_VERSION` bumped 1 → 2.
- `sarif_formatter.py`: fingerprint added to both
  `result.partialFingerprints` (SARIF's own purpose-built field) and
  `result.properties.fingerprint` (consistency with other formatters).
- `csv_formatter.py`: `fingerprint` appended as the **last** CSV
  column (not inserted mid-row, to avoid shifting any existing
  column's position for index-based consumers).
- `html_formatter.py`: fingerprint rendered per-finding via
  `annotate_result()` + `id(finding)` lookup, since this formatter
  iterates the flattened `all_findings` and needs the
  no-schema-change fingerprint map to recover module association.
- `compare_core.py`: rewritten to build **both** a fingerprint index
  and the original 4-tuple heuristic index for every report, matching
  fingerprint-first with heuristic fallback, **per-finding** (not
  per-report) — this is the fix for the mixed-vintage bug the Prompt 1
  handoff itself caught in testing (an old report with no
  `"fingerprint"` key compared against a new report that has one).

**All 5 diffs were re-verified by me, not just applied from the
handoff's own claims** — see EXECUTED below.

### 2. Suppression (`app/cli/suppression.py`)

Copied in as-is (already imports the real `fingerprint_for`, not a
stub — this session had the real Prompt 1 file available). Added
`--suppressions <path>` to `scan`, applied immediately after
`asyncio.run(_run(...))` and strictly before `formatter.render(result)`
— so both the rendered output and the later `determine_exit_code`
call see the already-filtered result, exactly as proposed.

### 3. Authentication (`app/cli/auth.py`)

Copied in as-is (identical file to the one produced earlier in this
same session for the standalone Prompt-3 execution — verified via
`diff`, byte-for-byte match). Applied the additive `ScanContext`
fields (`auth_headers`, `auth_cookies`) and `--auth-config <path>` on
`scan`.

**One deliberate deviation from the handoff's own proposed `main.py`
diff**: the handoff's diff resolved auth via a *second*,
top-level `asyncio.run(resolve_auth(...))` call in `scan()`, separate
from the `asyncio.run(_run(...))` call — which the handoff itself
flagged as inelegant (two sequential event loops) and explicitly
deferred to gatekeeper judgment. I moved auth resolution **inside**
`_run()` (before `ScanContext` construction), so `--auth-config`,
`--rate-limit`, and the scan itself all happen inside one `asyncio.run()`
call. `AuthConfigError`/`AuthLoginError` raised inside `_run()`
propagate up through that single `asyncio.run()` and are caught in
`scan()` exactly where the original diff caught them.

### 4. Rate limiting (`app/cli/throttle.py`)

Copied in as-is. Applied the additive `ScanContext.rate_limiter` field
using the handoff's own recommended approach: a `TYPE_CHECKING`-guarded
import of `RateLimiter` in `app/engine/scanners/base.py`, with the
field itself annotated as a string-quoted forward reference
(`"RateLimiter | None"`), so this engine-purity-boundary file never
takes a runtime dependency on `app/cli/`. Applied `--rate-limit <rps>`
on `scan`, constructing a `RateLimiter` and threading it into `_run()`.

### 5. Batch scanning (`app/cli/batch.py`)

Copied in as-is. Added the `scan-batch` subcommand largely as
proposed, reusing `_run()` and `sanitize_target` per the handoff's own
design, with **one gatekeeper addition beyond the original diff**:
`--suppressions`, `--auth-config`, and `--rate-limit` were added to
`scan-batch` too. Prompt 5's own handoff didn't include these because
Prompts 2-4 hadn't been integrated yet when it was written — it
explicitly flagged this gap ("the gatekeeper should decide whether
batch scanning should also accept `--suppressions`... likely yes, for
consistency"). Since `_run()` already accepts `auth_config` and
`rate_limiter` as of this same integration pass, leaving `scan-batch`
unable to use them would have been a silent, easily-missed gap rather
than a deliberate scope decision — so I closed it. This is called out
explicitly in `scan_batch`'s own docstring in the merged file, not
buried.

## Conflicts found and how resolved

Per the SHARED CONTEXT instructions, all proposed `main.py` diffs were
read together before any were applied, rather than applied as 4
sequential patches:

1. **All 4 of Prompts 2/3/4/5 add a new `typer.Option` parameter to
   `scan()`'s signature and a small block to its body.** None of the
   4 actually overlapped on flag *names* (`--suppressions`,
   `--auth-config`, `--rate-limit` are all distinct; Prompt 5's own
   flags live on a *new* command, not `scan()` at all), so this was
   straightforward concatenation, not true conflict resolution — but
   I verified that by reading all 4 diffs against the actual current
   file together, not by assuming non-overlap from each handoff's own
   self-report.
2. **`ScanContext` additive fields (Prompt 3's `auth_headers`/
   `auth_cookies`, Prompt 4's `rate_limiter`)** were applied as ONE
   combined diff to `app/engine/scanners/base.py`, per the task's
   explicit instruction — confirmed both are genuinely additive
   (all have defaults) by constructing `ScanContext()` with only its
   originally-required arguments afterward and checking the new
   fields' defaults.
3. **Auth-resolution event-loop structure** (see "3. Authentication"
   above) — the one place I diverged from a handoff's literal proposed
   diff rather than just merging it, because the handoff itself
   flagged this as an open question for gatekeeper judgment rather
   than a settled design.
4. **Batch scanning's flag set** (see "5. Batch scanning" above) — an
   addition beyond any single handoff's proposed diff, made explicit
   in-code and in this document rather than silently expanding scope.

No conflicts required choosing one proposal over another and
discarding parts of it — every proposed change from every handoff
landed in some form.

## VERIFICATION

**`python3 -m compileall app tests`**: exit code 0, clean, full repo.

**Formatter + compare_core integration — executed against real
objects, not read-through**:
```
JSON OK, fingerprints: ['f96b667a552a6160', 'f4bd99d1aea7cdd5']
SARIF OK
CSV OK, header: ['module', 'category', 'title', 'severity', 'confidence', 'affected_url', 'parameter_name', 'fingerprint']
HTML OK, fingerprint strings present
ALL FORMATTER INTEGRATION CHECKS PASSED
```
Built a real `CLIScanResult` with 2 findings across 2 modules, ran it
through all 4 formatters, and asserted the fingerprint value present
in each formatter's output matches `fingerprint_for()` computed
independently.

**`compare_core.py`'s mixed-vintage matching — executed, including the
exact bug scenario Prompt 1's own handoff caught**:
```
MIXED-VINTAGE MATCH TEST PASSED   (old report, no fingerprint key, vs new report with one -> correctly "unchanged", not new+resolved)
NEW-FINDING TEST PASSED
RESOLVED-FINDING TEST PASSED
```

**`ScanContext` additive-fields — executed**:
```
{} {} None
ScanContext additive-fields OK, no breakage of existing call sites
bad top-level app.cli imports (should be empty): []
```
Confirmed via direct AST inspection that `app/engine/scanners/base.py`
has no top-level (non-`TYPE_CHECKING`-guarded) import of `app.cli`
anywhere — the engine-purity boundary holds.

**`_run()`'s actual auth+rate-limiter composition logic — executed**
(the literal `_run()` function itself can't be imported in this
sandbox, since `app.engine.runner` transitively imports `httpx`,
which isn't installed here — confirmed, same limitation every prior
handoff in this project hit). I replicated `_run()`'s exact
auth-resolution-then-`ScanContext`-construction logic in a standalone
async test and ran it against the real `load_auth_config`,
`resolve_auth`, and `ScanContext`:
```
auth_headers: {'Authorization': 'Bearer tok-xyz'}
rate_limiter is same object: True
COMPOSITION LOGIC TEST PASSED (auth + rate_limiter -> ScanContext)
NO-AUTH-NO-LIMITER DEFAULT TEST PASSED
AuthConfigError correctly propagated: malformed TOML in auth config file .../bad.toml: ...
```

**Suppression + `--fail-on` interaction, and batch exit-code folding —
executed against the real shared logic each depends on**:
```
exit before suppression: 1 after: 0 summary: 1 finding suppressed (1 active, 0 expired-and-shown)
SCAN-FLOW SUPPRESSION+FAILON INTEGRATION TEST PASSED (matches main.py wiring)
BatchScanSummary(total_targets=2, completed_targets=1, errored_targets=1, total_findings=1, ...)
batch-wide exit code: 1
BATCH EXIT-CODE FOLDING TEST PASSED
```

**All 8 manual test scripts (round 1's 4 + this round's 4), copied
into `tests/unit/cli/` and run for real with `PYTHONPATH=.`**:
```
test_auth_manual.py        -> ALL CHECKS PASSED (36 assertions), exit 0
test_batch_manual.py       -> ALL 7 TESTS PASSED, exit 0
test_cli_history_and_compare_manual.py -> All checks passed, exit 0
test_csv_formatter.py      -> assertions passed (now shows the new fingerprint column), exit 0
test_html_formatter_manual.py -> ALL CHECKS PASSED, exit 0
test_sarif_manual.py       -> ALL CHECKS PASSED, exit 0
test_suppression_manual.py -> 16 passed, 0 failed, exit 0
test_throttle_manual.py    -> ALL CHECKS PASSED, exit 0
```
Notably, round 1's own `test_csv_formatter.py` and `test_sarif_manual.py`
— written before fingerprints existed — still pass cleanly against the
now-modified formatters, which is a real (not just claimed) regression
check on the formatter diffs.

**Full CLI smoke test via `typer.testing.CliRunner`**: NOT VERIFIED.
This sandbox has no network and `typer`/`httpx` are not installed —
confirmed (`ModuleNotFoundError` on direct import of both, and of
`app.cli.main` / `app.engine.runner`, which transitively require
them). This is the same limitation every single handoff in this
entire project (round 1 and round 2) has hit and documented; nothing
new here. `main.py` itself is therefore **STATICALLY REVIEWED, not
executed** — verified by `py_compile` (clean) and AST-parse (confirms
5 top-level functions: `_print_progress`, `_run`, `scan`,
`list_modules`, `scan_batch`, no syntax issues), plus the composition
tests above, which exercise every non-typer piece of logic `main.py`
glues together, just not through the actual `typer.Typer()` CLI
surface itself.

**Repo-wide stale-reference grep**: clean.
- No references to `fingerprint_LOCAL_STUB` anywhere under `app/`.
- No leftover `SCHEMA_VERSION = 1` anywhere.
- No leftover single-return-value `_findings_by_key` call sites.

**Engine-purity grep** (`app.db`/`app.api`/SQLAlchemy/FastAPI) across
`app/cli/` and the modified `app/engine/scanners/base.py`: clean — the
only matches are comment text stating the rule itself (in
`config.py`, `models.py`, `suppression.py`), not actual imports.

## STATUS

- **IMPLEMENTED**: `app/cli/fingerprint.py` (copied, 1 type-annotation
  fix), `app/cli/suppression.py` (copied as-is), `app/cli/auth.py`
  (copied as-is), `app/cli/throttle.py` (copied as-is),
  `app/cli/batch.py` (copied as-is), the 5 formatter/compare_core
  diffs, the combined `ScanContext` diff, the combined `main.py` diff
  (`--suppressions`/`--auth-config`/`--rate-limit` on `scan`, new
  `scan-batch` command).
- **EXECUTED**: everything under VERIFICATION above with real
  output shown — formatter integration, compare_core mixed-vintage
  matching, `ScanContext` additive-field safety + engine-purity AST
  check, `_run()`'s auth/rate-limiter composition logic (replicated
  exactly, since the real function is unimportable here),
  suppression+fail-on interaction, batch exit-code folding, and all 8
  manual test scripts.
- **STATICALLY REVIEWED**: `main.py` in full (can't be imported — no
  `typer`, no `httpx`, confirmed) — `py_compile` clean, AST-parse
  clean, and every piece of logic it contains that *can* run
  standalone was actually run (see EXECUTED). The literal
  `typer.Typer()` command-line surface (argument parsing, `--help`
  text, actual subprocess invocation) is not exercised anywhere in
  this project to date, round 1 included.
- **NOT VERIFIED**: full `typer.testing.CliRunner` smoke test (no
  typer/httpx in this sandbox — same limitation as every prior
  handoff).
- **FILES CREATED**: `app/cli/fingerprint.py`, `app/cli/suppression.py`,
  `app/cli/auth.py`, `app/cli/throttle.py`, `app/cli/batch.py`,
  `tests/unit/cli/test_suppression_manual.py`,
  `tests/unit/cli/test_auth_manual.py`,
  `tests/unit/cli/test_throttle_manual.py`,
  `tests/unit/cli/test_batch_manual.py`.
- **FILES MODIFIED**: `app/cli/formatters/json_formatter.py`,
  `app/cli/formatters/sarif_formatter.py`,
  `app/cli/formatters/csv_formatter.py`,
  `app/cli/formatters/html_formatter.py`,
  `app/cli/commands/compare_core.py`, `app/engine/scanners/base.py`,
  `app/cli/main.py`.
- **FILES NOT MODIFIED** (confirmed deliberately untouched):
  `app/cli/formatters/registry.py` (no new formatters this round),
  `app/cli/exit_codes.py`, `app/cli/config.py`,
  `app/cli/module_selection.py`, `app/cli/commands/history.py`,
  `app/cli/commands/history_core.py`, `pyproject.toml` (no new
  dependency needed anywhere — every new module is stdlib-only except
  `auth.py`'s form-mode path, which uses the already-declared `httpx`).

## KNOWN LIMITATIONS

Carried forward from the individual handoffs, still true after
integration:

1. **Auth and rate-limiting are primitives + `ScanContext` plumbing
   only.** `context.auth_headers`/`auth_cookies`/`rate_limiter` are
   populated correctly after this lands, but **none of the ~23
   scanner modules' own request-sending code reads them yet**.
   `--auth-config` and `--rate-limit` currently have zero effect on
   actual scan behavior until each module (or a shared
   `http_client.py` change) is retrofitted to consume these fields.
   This is real, load-bearing scope information, not a footnote — a
   user passing `--auth-config` today would reasonably expect
   authenticated requests and would not get them.
2. **`_perform_form_login`'s live network path is entirely
   unexercised** anywhere in this project — no network, no `httpx`,
   confirmed repeatedly. The pure functions it composes (CSRF scrape,
   request building, success detection) are individually tested; the
   real HTTP round-trip composing them is not.
3. **The CSRF "auto" scrape is page-wide, not form-scoped** — a login
   page with more than one form sharing a field name could resolve
   ambiguously (last-wins). Not seen as a common case.
4. **`success_indicator.status_code`'s cookie-presence check is an
   opinionated strengthening beyond the literal spec** — a target
   whose login succeeds via a non-cookie mechanism would be
   misdetected as a failure under this mode specifically;
   `redirect_url`/`cookie_name` modes don't have this issue.
5. **Suppression is exact-fingerprint-only** — no category/severity-wide
   mute mechanism exists; this is a documented product decision, not
   an oversight.
6. **`expires`/`added` in suppression entries are unvalidated ISO date
   strings**, compared lexicographically — a malformed date won't
   raise an error, it will just silently never compare as expired.
7. **Batch scanning writes `<output_dir>/<sanitized-target>.json`
   with no timestamp prefix** — a second run into the same
   `--output-dir` silently overwrites same-named-target reports from
   a prior run. Documented as a deliberate choice (the directory
   itself is "the when"), flagged in case per-run collision-avoidance
   is wanted later.
8. **The batch-wide exit-code mapping folds a per-target
   `EXIT_SCAN_FAILED` (3) down to 0** rather than propagating a
   distinct "batch had a totally-failed target" signal at the process
   exit-code level — that information is still visible via
   `errored_target_details` in the printed summary, just not in the
   exit code itself. A future round could add a dedicated
   `EXIT_BATCH_ALL_ERRORED` code to `exit_codes.py` if that's wanted;
   flagged rather than invented unilaterally here since that's a
   shared file.
9. **This is a partial integration** (5 of 9 round-2 prompts) — Prompts
   6 (rich UX), 7 (markdown/junit formatters), 8 (packaging polish),
   and 9 (pytest suite + CI workflow) have no deliverables yet and are
   not reflected anywhere in this zip. `app/cli/progress.py`,
   `app/cli/formatters/markdown_formatter.py`,
   `app/cli/formatters/junit_formatter.py`, `--version`, shell
   completion, the `Dockerfile`, and the converted pytest suite +
   `.github/workflows/cli.yml` all remain outstanding.
10. **No `typer.testing.CliRunner` smoke test has ever been run
    against this codebase**, round 1 or round 2 — every handoff in
    this entire project has hit the same no-network/no-typer sandbox
    limitation. The actual CLI's argument-parsing surface
    (`--help` text, flag aliasing, error message formatting via
    typer's own machinery) is unverified end-to-end. Everything
    *behind* that surface (the pure functions, the async composition
    logic, the formatters) has been verified as thoroughly as this
    sandbox allows.

## Deliverable

`MERGED_PROJECT_CLI_ROUND2_PARTIAL.zip` — the new canonical base for
whoever picks up Prompts 6-9 next, or for wiring auth/rate-limiting
into the scanner modules themselves (limitation #1 above).
