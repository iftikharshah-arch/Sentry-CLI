# HANDOFF: CLI Professionalization Round 2 — Gatekeeper Integration (FINAL: 9 of 9)

## Scope of this pass

This completes round-2 integration. `HANDOFF_cliB_integration.md`
(the partial version, included alongside this one for the full
per-feature detail on Prompts 1-5) integrated 5 of 9 prompts into
`MERGED_PROJECT_CLI_ROUND2_PARTIAL.zip`. This pass takes that zip as
its base and integrates the remaining 4 — Session B's Prompts 6-9 —
producing the final round-2 deliverable.

| # | Feature | Status |
|---|---|---|
| 1 | Finding fingerprints | Integrated (prior pass) |
| 2 | Suppression / baseline | Integrated (prior pass) |
| 3 | Authentication | Integrated (prior pass) |
| 4 | Rate limiting | Integrated (prior pass) |
| 5 | Batch / multi-target scanning | Integrated (prior pass) |
| 6 | Rich terminal UX | **Integrated this pass** |
| 7 | Markdown + JUnit formatters | **Integrated this pass** |
| 8 | Packaging polish (--version, completion, Dockerfile) | **Integrated this pass** |
| 9 | Real pytest suite + CI workflow | **Integrated this pass** |

All 9 round-2 prompts are now reflected in the final zip.

## What was applied from each of Session B's 4

### 6. Rich terminal UX (`app/cli/progress.py`)

Copied in as-is (no changes needed to the file itself). Applied the
handoff's proposed `main.py` diff essentially as written:
- `_run()` gained an `on_progress: OnProgress | None = _print_progress`
  parameter, replacing the hardcoded `_print_progress` in its
  `run_scan(...)` call.
- `scan()` gained `--quiet`/`-q` and `--verbose`/`-v`, validated via
  `resolve_display_mode` (raises `ProgressConfigError` on both given
  → `typer.Exit(code=2)`, same pattern as every other option-resolution
  error in this file).
- In quiet mode, `on_progress=None` is passed straight through (`run_scan`
  already accepts that). Otherwise a `RichProgressReporter` is built
  via `make_console`/`RichProgressReporter(console, verbose=...)`, used
  as `on_progress`, and `.finish()`'d immediately after
  `asyncio.run(_run(...))` returns — before any further stderr output,
  so the live display doesn't visually collide with it.

**One deviation beyond the handoff's own proposed diff, applied here**:
the handoff explicitly flagged that its diff *only* silenced the
progress bar, not `scan()`'s other stderr status lines (`"Report
written to..."`, `"Saved to history..."`), and left closing that gap
to gatekeeper judgment. Closed it here — `--quiet` now also gates the
suppression-summary, report-written, and saved-to-history lines behind
`if not quiet:`. The rendered report itself (stdout, or the `--output`
file's contents) is **never** gated — that's the actual output
`--quiet`'s "useful for scripting/piping" framing exists to protect,
not something to suppress.

**Signature-match claim independently re-verified, not just trusted**:
the handoff's own confirmation that `RichProgressReporter.__call__`
matches `OnProgress` was read-only (no `typer`/`runner.py` available in
that session). Re-confirmed here the same way: both signatures read
directly from source —
```python
# app/engine/runner.py
OnProgress = Callable[[str, int, int], Awaitable[None]]
# app/cli/progress.py
async def __call__(self, module_name: str, completed_count: int, total_count: int) -> None:
```
— match. Additionally re-ran the handoff's own stubbed-`rich`
execution test (injecting fake `Console`/`Progress` objects into
`sys.modules`) against the file in its **final, merged location**
(`app/cli/progress.py` as it now sits in this integrated tree, not a
standalone copy) to confirm nothing broke in transit: `resolve_display_mode`,
`make_console`, and `RichProgressReporter` construction all behaved
identically post-merge. See EXECUTED below for output.

### 7. Markdown + JUnit formatters (`app/cli/formatters/markdown_formatter.py`, `junit_formatter.py`)

Registered both in `app/cli/formatters/registry.py` (`"markdown"`,
`"junit"`) per the handoff's one-line entries. No `main.py` diff was
needed or proposed — both plug into the existing `--format` flag.

**A real deviation from the handoff, made and documented here**: the
round-2 Prompt 7 text for this session explicitly said fingerprinting
was no longer optional — *"Use `fingerprint_for` from
`app.cli.fingerprint` ... this is no longer optional/stubbed"* — but
neither submitted formatter actually called it (confirmed by grep:
zero occurrences of "fingerprint" in either file as submitted). The
handoff's own KNOWN LIMITATIONS section acknowledged this gap and
called it a skipped nice-to-have, which undersells it against the
prompt's actual wording. Since the real `app/cli/fingerprint.py` was
already sitting in this same integration tree (from Prompt 1), I fixed
this in place rather than sending it back:
- **Markdown**: each severity section's table gained a `Fingerprint`
  column (last column, after Parameter), rendered via
  `fingerprint_for(module_name, finding)` and passed through the same
  `_escape_cell` every other cell already uses.
- **JUnit**: each finding testcase's `<system-out>` block gained a
  trailing `fingerprint: ...` line (alongside severity/category/etc.),
  via the same function. Not used as the `name`/`classname` attribute
  — those stay human-readable per the file's existing
  `_finding_testcase_name` convention; the fingerprint is supplementary
  identity information for tooling, not the primary CI-UI label.

Both changes were then actually exercised (not just read) against a
synthetic multi-severity, multi-module `CLIScanResult` run through
`FORMATTER_REGISTRY["markdown"]`/`["junit"]` — see EXECUTED below for
the real fingerprint values that came out and the structural checks
performed on both outputs.

### 8. Packaging polish (`app/cli/version.py`, `Dockerfile.cli`, `COMPLETION.md`)

- `app/cli/version.py` copied in as-is; `get_version()` re-run here
  against the real `pyproject.toml` in its final merged location —
  returns `"0.1.0"`, matching `pyproject.toml`'s `[project].version`.
- **`--version` diff applied to `main.py`** essentially as proposed: a
  `_version_callback` plus a new `@app.callback()`-decorated `main()`
  function with the eager `--version` option. Confirmed before
  applying that no other prompt's diff also added an `@app.callback()`
  (the handoff itself flagged this as a possible collision to check) —
  none did; `main.py` had zero `@app.callback()` usage before this
  diff, so this was a clean addition, not a merge of two callbacks.
- **Shell completion (Part B)**: no `main.py` diff was proposed or
  needed (Session B's own reading of typer's docs concluded
  `add_completion` defaults to enabled and the current
  `typer.Typer(help=...)` construction doesn't disable it) — nothing
  to apply here. `COMPLETION.md` copied in as-is.
- **Dockerfile (Part C)**: `Dockerfile.cli` copied to the `backend/`
  repo root, alongside the pre-existing `Dockerfile` (the FastAPI
  server image) — confirmed both files coexist at that path without
  collision (`ls Dockerfile*` shows both present, neither overwritten).

**A real gap the handoff surfaced and flagged, fixed here rather than
left as a Dockerfile-local workaround**: `pyproject.toml` declared
`typer`/`rich` under the `cli` extra but had **no top-level
`[project].dependencies` at all**, meaning `pip install .[cli]` alone
never actually installed `httpx`/`dnspython`/`pydantic` — the engine's
own runtime deps. `Dockerfile.cli` worked around this locally by
hardcoding those three packages' exact pins. Since `pyproject.toml` is
mine to touch as gatekeeper (it wasn't Session B's to edit directly),
fixed it at the source instead:
```toml
[project]
...
dependencies = [
    "httpx==0.27.2",
    "dnspython==2.6.1",
    "pydantic==2.9.2",
]
```
pinned identically to `requirements.txt`'s own versions, confirmed by
reading `requirements.txt` directly before writing this. This means
`pip install .[cli]` is now sufficient on its own everywhere a
consumer needs it — not just inside `Dockerfile.cli` — and the pins
live in one place. `Dockerfile.cli`'s own hardcoded pins are now
redundant with this but harmless (same versions); left as-is rather
than editing Session B's Dockerfile content, since the redundancy
causes no actual problem and the file's own header comments already
explain why the pins are there.

### 9. Real pytest suite + CI workflow

Copied in Session B's `tests/unit/cli/*.py` (Part A conversions +
Part B new round-2 test files + `conftest.py` + `_round2_stubs.py`)
and `.github/workflows/cli.yml`.

**Test-directory reconciliation performed here** (not automatic from
a plain file copy): the base zip this session started from
(`MERGED_PROJECT_CLI_ROUND2_PARTIAL.zip`) already contained
`test_sarif_manual.py`, `test_html_formatter_manual.py`,
`test_cli_history_and_compare_manual.py`, and `test_csv_formatter.py`
from round 1, plus `test_auth_manual.py`, `test_throttle_manual.py`,
`test_batch_manual.py`, `test_suppression_manual.py` from the prior
round-2 pass (Prompts 2-5's own EXECUTED verification scripts, added
as real deliverables in that pass). A blind copy of Session B's tests
directory on top would have left **both** the old manual scripts and
their new pytest-converted replacements sitting side by side. Per
Session B's own conversion table (which says the 3 renamed originals
were deleted on their end, and `test_csv_formatter.py` was converted
in place under the same filename), I deleted the 3 superseded
originals here (`test_sarif_manual.py`, `test_html_formatter_manual.py`,
`test_cli_history_and_compare_manual.py`) and let Session B's
`test_csv_formatter.py` (already same filename) overwrite the old one.

**`test_auth_manual.py`, `test_throttle_manual.py`, `test_batch_manual.py`,
`test_suppression_manual.py` were deliberately kept**, not deleted —
Session B's Prompt 9 scope (per its own prompt text) was converting
round 1's 4 specific scripts plus writing *new* tests against
Prompts 2/4/5's contracts; it never took on converting these 4
round-2-era manual scripts, and nothing instructed removing them. They
now coexist with Session B's new `test_suppression.py`/`test_throttle.py`/
`test_batch.py` (contract-driven, now running against the real modules
— see below) — some coverage overlap, but no conflict, and removing
working, real, EXECUTED test coverage without instruction to do so
felt like the wrong call to make unilaterally.

**A real bug found and fixed during this reconciliation, not present
in any single handoff's own report**: `tests/unit/cli/test_throttle_manual.py`
defines 5 `async def test_*` functions with no `@pytest.mark.asyncio`
marker (unlike the pre-existing `tests/unit/test_tls_scanner.py`,
which already uses that marker convention elsewhere in this same
suite). Plain `pytest` does not natively await `async def` test
functions without a plugin — depending on the installed pytest
version, this is either a clear collection error, or (worse, on some
versions/configurations) a silent `PytestUnhandledCoroutineWarning`
with the test reported as *passed* despite its body, and every
`assert` inside it, never actually running. For a rate limiter that
exists specifically to prevent a scanner from hammering someone's
production target, a test suite that silently stops testing it is a
real, meaningful gap, not a cosmetic one. Fixed:
- Added `@pytest.mark.asyncio` to all 5 async test functions in
  `test_throttle_manual.py`, matching the convention already
  established in `test_tls_scanner.py` (rather than introducing a
  second pattern like `asyncio_mode = "auto"`).
- Guarded the new `import pytest` with a try/except that falls back to
  a no-op stub decorator when pytest isn't installed, so the file's
  own documented direct-run path (`python3 test_throttle_manual.py`)
  keeps working in a sandbox with no pytest — verified by actually
  running it that way; see EXECUTED below.
- Added `pytest-asyncio` to `.github/workflows/cli.yml`'s install step
  (previously only `pip install pytest`) — without the plugin
  installed, the `@pytest.mark.asyncio` markers themselves don't do
  anything either; both halves of the fix were needed together.

**Every round-2 contract-driven test file's import-resolution was
re-verified against the real, now-integrated modules** (not just
trusted from Session B's own report, which was written when none of
Prompts 1/2/4/5's real files existed in that sandbox): imported
`app.cli.fingerprint.fingerprint_for`, `app.cli.suppression.{SuppressionEntry,
apply_suppressions, load_suppressions}`, `app.cli.batch.{parse_targets_file,
summarize_batch, BatchScanSummary}`, and `app.cli.throttle.RateLimiter`
directly — every name each test file's `try: from app.cli.X import ...`
block expects is actually present with a matching signature. `test_fingerprint.py`
specifically (the one file with no hard `import pytest` dependency)
was executed directly, function by function, confirming it resolves
`_USING_REAL_MODULE = True` and every one of its 12 test functions
passes against the real `fingerprint.py` — not the `_round2_stubs.py`
fallback. `test_suppression.py`/`test_batch.py`/`test_throttle.py` hard-import
`pytest` at module level (for fixtures/`pytest.raises`) and couldn't be
executed directly in this pytest-less sandbox, consistent with every
prior handoff's same limitation — but their import contracts against
the real modules were confirmed as above.

## Conflicts found and how resolved

1. **`@app.callback()`**: only Prompt 8 added one; no collision to
   resolve, but explicitly checked for one (per the handoff's own
   flagged risk) before applying.
2. **Test-directory duplication** (old manual scripts vs. Session B's
   pytest conversions): resolved per Session B's own stated
   conversion table, described above — not a disagreement between two
   proposals, but a mechanical step neither individual handoff could
   perform for itself since neither session had the other's files.
3. **`pyproject.toml`'s missing base dependencies**: flagged by Prompt
   8's handoff as "outside this prompt's owned files," fixed here as
   the actual owner of that file this round.
4. **`test_throttle_manual.py`'s missing async markers**: not flagged
   by any handoff (neither the prior round-2 pass that wrote the file,
   nor Session B, which never touched it) — found independently during
   this pass's test-suite verification, not a resolution of competing
   proposals.

## IMPLEMENTED

- `app/cli/progress.py` (Session B, unmodified) + `main.py`'s
  `--quiet`/`--verbose` wiring (applied per handoff, extended per the
  deviation noted above).
- `app/cli/formatters/markdown_formatter.py`,
  `app/cli/formatters/junit_formatter.py` (Session B, fingerprint
  wiring added here) + `FORMATTER_REGISTRY` entries.
- `app/cli/version.py` (Session B, unmodified) + `main.py`'s
  `--version` callback.
- `Dockerfile.cli`, `COMPLETION.md` (Session B, unmodified).
- `pyproject.toml`'s `[project].dependencies` (gatekeeper addition).
- `tests/unit/cli/*` reconciled set (Session B's conversions/new files
  + the 4 pre-existing round-2 manual scripts, minus the 3 superseded
  originals) + `.github/workflows/cli.yml` (Session B, `pytest-asyncio`
  added here) + `test_throttle_manual.py`'s async-marker fix
  (gatekeeper addition).

## EXECUTED

All of the following were actually run in this integration pass, not
carried over from any handoff's own self-report:

- `python3 -m py_compile` on every new/modified file individually, and
  `python3 -m compileall app tests` across the whole merged tree —
  **exit 0**.
- Rendered a synthetic multi-module, multi-severity `CLIScanResult`
  through `FORMATTER_REGISTRY["markdown"]` and `["junit"]`:
  - Markdown output contains the new `Fingerprint` column header and
    real 16-hex-char fingerprint values (e.g. `f3ab8b880da6ee07`) in
    each severity table row; every table row's pipe count is
    structurally consistent.
  - JUnit output parses back via `xml.etree.ElementTree.fromstring()`
    without error; `<testsuites>` has 3 `<testsuite>` children matching
    the 3 synthetic modules by name; the module with a critical finding
    shows `failures="1"` (the medium finding in the same module
    correctly does *not* count as a failure, confirming the
    high/critical-only threshold); the zero-finding module produces
    exactly one passing `no_findings` `<testcase>`; the failed module
    produces one `<e>` under `errors="1"`; every finding testcase's
    `<system-out>` contains a `fingerprint: ...` line with a real value.
- `resolve_display_mode`/`make_console`/`RichProgressReporter`
  construction re-verified against a stubbed `rich` injected into
  `sys.modules`, run against `app/cli/progress.py` in its final merged
  path (not a standalone copy) — mode resolution, both-flags-error, and
  console-mode selection all behave identically to Session B's own
  standalone verification.
- `app.cli.version.get_version()` called directly against the real,
  merged `pyproject.toml` — returns `"0.1.0"`.
- `ScanContext()` constructed with only its originally-required
  arguments, post-merge — `auth_headers`/`auth_cookies`/`rate_limiter`
  all confirmed still default to `{}`/`{}`/`None` (genuinely additive,
  re-confirmed after this pass's own edits, not just trusted from the
  prior pass).
- `app/cli/main.py` parsed via `ast.parse` post-merge — confirmed valid
  Python and confirmed every expected top-level function
  (`_version_callback`, `main`, `_print_progress`, `_run`, `scan`,
  `list_modules`, `scan_batch`) is present exactly once.
- `test_throttle_manual.py`, post-fix, actually run directly
  (`python3 tests/unit/cli/test_throttle_manual.py`, no pytest
  installed) — all 5 checks print `PASS`, confirming the pytest-marker
  fix didn't break the file's own documented no-pytest fallback path.
- `test_fingerprint.py` imported and every one of its 12 no-fixture
  `test_*` functions called directly — all pass, confirmed running
  against the real `fingerprint.py` (`_USING_REAL_MODULE = True`), not
  the stub.
- Import-contract check: `app.cli.suppression.{SuppressionEntry,
  apply_suppressions, load_suppressions, SuppressionOutcome}`,
  `app.cli.batch.{parse_targets_file, summarize_batch, BatchScanSummary}`,
  `app.cli.throttle.RateLimiter` all imported successfully and expose
  the exact names `test_suppression.py`/`test_batch.py`/`test_throttle.py`
  expect.
- Repo-wide grep for stale references to the 3 deleted manual test
  filenames — zero hits outside historical docstring mentions inside
  their own pytest-converted replacements (harmless, descriptive text,
  not broken imports/paths).
- Engine-purity grep (`app.db`/`app.api`/SQLAlchemy/FastAPI, case-insensitive)
  across every file under `app/cli/`, `app/cli/formatters/`, and
  `app/engine/scanners/base.py` — zero real hits (only self-referential
  comments stating the rule itself, in files that predate this pass).

## STATICALLY REVIEWED

- `Dockerfile.cli` — read line by line (as Session B's own handoff
  already did); not built or run, no `docker` binary and no network in
  this sandbox either, consistent with every project handoff to date.
- `.github/workflows/cli.yml` — read in full; structural sanity check
  only (`jobs:`/`runs-on:`/`steps:` presence), since no PyYAML is
  available in this sandbox for a real parse either. Cannot be
  triggered against real GitHub Actions from here.
- `COMPLETION.md` — read in full; its own guidance (`--install-completion`/
  `--show-completion` being typer defaults) matches what Session B's
  handoff separately confirmed by reading typer's documented behavior.

## NOT VERIFIED

- Full `typer.testing.CliRunner` smoke test of `scan`/`scan-batch`/
  `history`/`compare`/`list-modules` with all 6 formatters and every
  flag (`--quiet`, `--verbose`, `--version`, `--suppressions`,
  `--auth-config`, `--rate-limit`, `--modules`, `--fail-on`) —
  `typer`/`httpx`/`rich` remain uninstallable in this sandbox (no
  network), the same standing limitation every handoff in this entire
  project has hit, round 1 and round 2 alike.
- Real `pytest tests/ -v` execution — `pytest` itself is not installed
  here. Every test file was `py_compile`d clean, and as much of their
  actual logic as could be driven without `pytest`/`typer` present was
  driven directly (see EXECUTED). `test_suppression.py`/`test_batch.py`/
  `test_throttle.py` specifically could not be executed at all here
  (hard `import pytest` at module level, for fixtures/`pytest.raises`)
  beyond the import-contract check described above.
- `Dockerfile.cli` actually building or running.
- Real `rich`/`typer` rendering behavior — every `rich`-touching check
  in this pass used a hand-built stub matching the assumed API shape
  (same caveat Session B's own handoff already carried forward), never
  the real installed package.

## FILES CREATED (this pass, beyond what the prior partial-integration pass already created)

- `app/cli/progress.py`
- `app/cli/formatters/markdown_formatter.py`
- `app/cli/formatters/junit_formatter.py`
- `app/cli/version.py`
- `Dockerfile.cli`
- `COMPLETION.md`
- `tests/unit/cli/test_sarif_formatter.py`
- `tests/unit/cli/test_html_formatter.py`
- `tests/unit/cli/test_history_and_compare.py`
- `tests/unit/cli/test_fingerprint.py`
- `tests/unit/cli/test_suppression.py`
- `tests/unit/cli/test_throttle.py`
- `tests/unit/cli/test_batch.py`
- `tests/unit/cli/_round2_stubs.py`
- `tests/unit/cli/conftest.py` (Session B's version; supersedes any
  round-1 conftest if one existed at this path)
- `.github/workflows/cli.yml`

## FILES MODIFIED (this pass)

- `app/cli/main.py` (`--quiet`/`--verbose`/`--version`, `_run`'s
  `on_progress` parameter, quiet-gated status lines)
- `app/cli/formatters/registry.py` (`markdown`, `junit` entries)
- `app/cli/formatters/markdown_formatter.py` (fingerprint column —
  gatekeeper addition beyond Session B's submission)
- `app/cli/formatters/junit_formatter.py` (fingerprint in
  `<system-out>` — gatekeeper addition beyond Session B's submission)
- `pyproject.toml` (`[project].dependencies` — gatekeeper addition,
  outside any single prompt's own scope)
- `tests/unit/cli/test_csv_formatter.py` (overwritten by Session B's
  pytest-converted version, same filename)
- `tests/unit/cli/test_throttle_manual.py` (`@pytest.mark.asyncio`
  markers + pytest-import fallback — gatekeeper fix, not from any
  handoff)

## FILES DELETED (this pass)

- `tests/unit/cli/test_sarif_manual.py` (superseded by
  `test_sarif_formatter.py`)
- `tests/unit/cli/test_html_formatter_manual.py` (superseded by
  `test_html_formatter.py`)
- `tests/unit/cli/test_cli_history_and_compare_manual.py` (superseded
  by `test_history_and_compare.py`)

## FILES DELIBERATELY NOT MODIFIED/NOT DELETED

- `tests/unit/cli/test_auth_manual.py`,
  `tests/unit/cli/test_suppression_manual.py`,
  `tests/unit/cli/test_batch_manual.py` — kept; see "Real pytest suite
  + CI workflow" section above for why these weren't in Session B's
  conversion scope and weren't removed unilaterally here.
- `app/cli/auth.py`, `app/cli/suppression.py`, `app/cli/batch.py`,
  `app/cli/throttle.py`, `app/cli/fingerprint.py`,
  `app/cli/commands/compare_core.py` — untouched this pass; already
  integrated in the prior partial pass, see that document for their
  own detail.

## KNOWN LIMITATIONS (cumulative — carried forward from the partial handoff, plus new ones from this pass)

Carried forward unchanged from `HANDOFF_cliB_integration.md` (the
partial version) — still true, not re-litigated here:
1. Authentication is a primitive + plumbing hook only — not consumed
   by any of the 23 scanner modules' own request code yet.
2. `_perform_form_login`'s live network path is entirely unexercised
   in this sandbox.
3. The CSRF "auto" scrape is page-wide, not form-scoped.
4. `success_indicator.status_code`'s cookie-presence check is an
   opinionated strengthening beyond the literal spec.
5. Suppression is exact-fingerprint-only, no category/severity-wide
   mute mechanism.
6. `expires`/`added` in suppression entries are unvalidated,
   lexicographically-compared ISO date strings.
7. Batch scanning's per-target JSON filenames have no timestamp
   prefix — same-target reruns into the same `--output-dir` overwrite.
8. **[FIXED — see "Bug fixes applied after review" below]** ~~Batch-wide
   exit code folds a per-target `EXIT_SCAN_FAILED` (3) to 0 rather
   than propagating a distinct batch-level signal.~~ This was
   previously filed here as an accepted design tradeoff. An external
   review correctly identified it as a genuine regression, not a
   tradeoff: `summary.errored_targets` only counts targets that raised
   an `Exception` during scanning, so a target whose modules all
   failed internally (`ModuleStatus.FAILURE`, zero findings, no
   exception raised) was silently exiting 0 with no signal anywhere —
   not in the exit code, not in `errored_targets`. Fixed; see below.
9. No `typer.testing.CliRunner` smoke test has ever been run against
   this codebase, round 1 or round 2, for the reason stated repeatedly
   above.

New in this pass:
10. **Rate limiting/throttling is also a primitive + plumbing hook
    only** — `RateLimiter`/`ScanContext.rate_limiter` exist and
    `--rate-limit` threads through, but no individual scanner module's
    own outbound-request code calls `rate_limiter.acquire()` yet. Same
    category of gap as limitation #1 (auth), explicitly load-bearing:
    a user passing `--rate-limit 2` today gets no actual throttling of
    any module's real HTTP traffic.
11. **`rich`'s actual runtime behavior remains unverified** — every
    check in both this pass and Session B's own verification used a
    hand-built stub matching assumed API shape (`Console(quiet=...)`,
    `Progress(*columns, console=..., transient=...)`, etc.), never the
    real installed package. First real run with `rich` actually
    installed should be treated as a genuine first-time smoke test,
    not a formality.
12. **`Dockerfile.cli` is unbuilt/unrun** — statically reviewed twice
    now (Session B, then this pass), never executed. `docker build -f
    Dockerfile.cli -t vulnscan-cli . && docker run vulnscan-cli
    --version` (the `--version` flag now actually exists, unlike when
    Session B wrote the Dockerfile) is the natural first real
    verification for whoever has Docker available.
13. **`test_suppression.py`/`test_batch.py`/`test_throttle.py` (the
    new round-2 contract tests) have never actually been run under
    real `pytest`** — only their import contracts against the real
    modules were confirmed here. `test_fingerprint.py` is the one
    exception, genuinely executed function-by-function against the
    real `fingerprint.py`.
14. **`test_auth_manual.py`/`test_suppression_manual.py`/
    `test_batch_manual.py` overlap in coverage with the newer
    contract-driven `test_suppression.py`/`test_batch.py`** (no
    equivalent new file exists for auth) — both sets currently coexist
    in `tests/unit/cli/`; a future pass may want to consolidate rather
    than run both indefinitely, but that's a real design decision
    (which assertions from which set are load-bearing) rather than a
    mechanical cleanup, so it wasn't made unilaterally here.
15. **`Dockerfile.cli`'s own hardcoded httpx/dnspython/pydantic pins
    are now redundant** with the `pyproject.toml` fix in this pass
    (same versions, so harmless, but two sources of truth for the same
    three pins where there's now reason to have only one). Not
    consolidated here since it would mean editing Session B's
    Dockerfile content beyond what was necessary to fix the actual
    gap.

## Bug fixes applied after external review

An external review of this handoff and the merged codebase surfaced
two real issues, both now fixed and reverified against the actual
code (not just described):

1. **Batch exit-code bug (`app/cli/main.py`, `scan-batch`).** The
   previously-shipped line

       exit_code = max(exit_code, target_exit if target_exit != EXIT_SCAN_FAILED else 0)

   special-cased a per-target `EXIT_SCAN_FAILED` (3) down to 0 before
   folding into the batch-wide `max()`. This was documented (limitation
   #8, original wording) as an intentional tradeoff on the theory that
   `summary.errored_targets` already surfaces a fully-failed target.
   That reasoning was wrong: `errored_targets` (see `batch.py`,
   `summarize_batch`) only increments for a target whose scan raised an
   `Exception` — a target that completed the batch loop normally but
   whose every `ModuleResult` came back `ModuleStatus.FAILURE` with
   zero findings is not an exception, so it was invisible to both
   `errored_targets` AND the exit code. Reproduced directly against the
   real `determine_exit_code`:

       per-target exit codes: [3, 0]   # one target all-modules-failed, one clean
       exit_code (before fix) = 0      # WRONG — silently looked clean
       exit_code (after fix)  = 3      # correct

   **Fix:** removed the special-case; the loop now does plain
   `exit_code = max(exit_code, target_exit)`. `EXIT_SCAN_FAILED` (3)
   already orders correctly above `EXIT_FAIL_ON_TRIGGERED` (1) above
   `EXIT_OK` (0), so no other special-casing is needed — `max()` alone
   produces the correct worst-case-wins behavior across mixed outcomes.
   Also removed the now-unused `EXIT_SCAN_FAILED` import from
   `main.py`. Verified: `python3 -m py_compile app/cli/main.py` clean,
   full `python3 -m compileall app tests` clean, and the reproduction
   above re-run against the patched code confirms `exit_code == 3`.
   Limitation #8 above is struck through and left in place (not
   deleted) so the correction is visible in context rather than making
   the original mischaracterization disappear from the record.

2. **`tests/unit/cli/test_fingerprint.py` reproducibility gap.** This
   file is real pytest (`def test_*`, plain `assert`) with no
   `if __name__ == "__main__":` block, so in a sandbox without pytest
   installed there was no single command a reviewer could run to
   reproduce "these tests pass" — the closest any pass got was manually
   importing and calling each function, which isn't rerunnable or
   independently checkable. **Fix:** added a minimal, stdlib-only
   `__main__` runner (same pattern already used by this directory's
   `test_*_manual.py` files) that discovers every module-level `test_*`
   function and runs it with PASS/FAIL output, plus the same
   `sys.path.insert(0, ".")` convention those files use so it resolves
   `app`/`tests` when run directly from the `backend/` root. This does
   not change pytest's own collection/execution of the file at all —
   the test functions themselves are untouched. Reverified:

       $ python3 -m py_compile tests/unit/cli/test_fingerprint.py
       $ python3 tests/unit/cli/test_fingerprint.py
       PASS: test_fingerprint_changes_with_different_affected_url
       ... (12 total)
       === RESULTS: 12 passed, 0 failed (using real app.cli.fingerprint) ===

   Run from `backend/` with no `PYTHONPATH` set and no flags — matching
   how every other manual test script in this directory is documented
   to be run.

## Deliverable

`MERGED_PROJECT_CLI_ROUND2_FINAL.zip` — all 9 round-2 prompts
integrated, plus the two bug fixes above applied after external
review. This is the canonical base for: wiring auth/rate-limiting
into the 23 scanner modules themselves (limitations #1/#10), a real
`docker build`/`pytest`/`typer.testing.CliRunner` pass by whoever has
network+Docker available (limitations #9/#12/#13), and any future
round-3 work.
