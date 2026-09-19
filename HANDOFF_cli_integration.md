# HANDOFF: CLI expansion — gatekeeper integration (Prompt 7)

Integrates all 6 CLI feature submissions (SARIF, HTML, CSV formatters;
module-selection + exit-codes; config; history + compare) into
`app/cli/main.py` and `app/cli/formatters/registry.py`, on top of
`MERGED_PROJECT_WITH_CLI_SCAFFOLD.zip`.

## 1. What was applied from each handoff

### HANDOFF_cli_sarif.md → `app/cli/formatters/sarif_formatter.py`
Applied as-is, no changes needed. Registered in `registry.py` under
`"sarif"`. No dependency additions (stdlib `json` only).

### HANDOFF_cli_html.md → `app/cli/formatters/html_formatter.py`
Applied as-is, no changes needed. Registered under `"html"`. Confirmed
the author's choice not to pull in Jinja2 — plain f-strings are fine
for this scope and keep the `cli` optional-dependency group at
`typer`+`rich` only.

### HANDOFF_cli_csv.md → `app/cli/formatters/csv_formatter.py`
Applied as-is, no changes needed. Registered under `"csv"`.

### HANDOFF_cli_module_selection_and_exit_codes.md →
`app/cli/module_selection.py`, `app/cli/exit_codes.py`
Applied as-is. Main.py diff applied with one adjustment: merged with
the config-file diff (see §3) so `--modules`/`--exclude-modules`
resolve against `file_defaults.get("include_modules"/"exclude_modules")`
when the flags themselves aren't given, per this handoff's own note
that the merge point is "config.get(...) the same way format/timeout
do." No conflicts — flag names don't collide with anything from the
other 5 handoffs.

### HANDOFF_cli_config.md → `app/cli/config.py`
Applied as-is. Main.py diff applied, including changing `--format`/
`--timeout`'s typer defaults to `None` so the three-way precedence
(explicit flag > config file > hardcoded default) is representable,
exactly as the handoff specified.

### HANDOFF_cli_history_and_compare.md →
`app/cli/commands/{__init__,history_core,history,compare_core,compare}.py`
Applied as-is. `--save` flag and `history_app`/`compare` registration
applied per the exact diff given. No flag-name collision with
`--modules`/`--exclude-modules`/`--fail-on`/`--config`.

## 2. Conflicts found and how resolved

**One real merge point, not a conflict**: both the module-selection
handoff and the config handoff propose edits to the same block of
`scan()` (option resolution before the scan runs). Neither one's diff
is independently a no-op combined with the other's — applying both
naively would define `resolved_format`/`resolved_timeout` twice and
never define `resolved_include`/`resolved_exclude` from config at all.
Resolved by writing one option-resolution block in the final `main.py`
that does both in sequence: load config → resolve `format`/`timeout`
(flag wins, else config, else hardcoded default) → resolve
`modules`/`exclude_modules` the same way → call `resolve_modules()`.
This was flagged as the expected merge point by both source handoffs
(HANDOFF_cli_config.md's note: "the natural merge point is right after
`file_defaults = load_config(config)`"), so this isn't a judgment call
between two conflicting designs, just executing the join both authors
already anticipated.

No other overlapping edits, flag-name collisions, or contradictory
design choices were found across the 6 handoffs.

## 3. `runner.py` open question — resolved

**Decision: kept post-hoc filtering in `app/cli/main.py`'s `_run()`.
Did not add a module-order-override parameter to `run_scan()`.**

Rationale: `run_scan()` populates `context.prior_results[module_name]`
for every module as it completes, and later modules read from
`prior_results` to inform their own checks (per
`app/engine/scanners/base.py`'s `ScanContext` docstring — "modules
read what they need from `prior_results`"). If `--exclude-modules`
caused `run_scan()` to truly skip a module rather than just hide its
result, any *other* module that depends on that skipped module's
output would silently behave differently than it does in an
unfiltered scan (e.g. missing a `prior_results` entry it normally
reads). That's a behavior change to the scan itself, not just to what
the CLI displays — and the scanner dependency graph isn't documented
anywhere in this codebase I could check within `app/cli/`'s
boundaries, so I can't rule out that risk.

Post-hoc filtering (the CLI submission's approach) guarantees every
module still runs exactly as it would in an unfiltered scan — same
`prior_results`, same behavior — and only affects which `ModuleResult`s
end up in the final `CLIScanResult`. The cost is real (excluded
modules' runtime is still paid), but it's a performance cost, not a
correctness risk. Given `run_scan()` is also the orchestrator's
web-API code path (a caller I can't fully evaluate from `app/cli/`
alone, per the original prompt's framing), I chose not to touch
`app/engine/runner.py` at all this round.

**Recommendation for future work**: if the scanner module dependency
graph is ever made explicit (e.g. each module declaring which other
modules' `prior_results` it reads), a true skip-before-run optimization
could be added safely — skip a module only if no *retained* module
depends on it. Out of scope here.

## 4. New formatters registered

`app/cli/formatters/registry.py`:
```python
FORMATTER_REGISTRY: dict[str, OutputFormatter] = {
    "json": JSONFormatter(),
    "sarif": SARIFFormatter(),
    "html": HTMLFormatter(),
    "csv": CSVFormatter(),
}
```

## 5. New dependencies

None. `tomllib` (config.py) is stdlib in Python 3.11+, matching this
project's existing `requires-python = ">=3.11"` — no `pyproject.toml`
change needed. All 3 new formatters and all of history/compare use
only stdlib (`json`, `csv`, `io`, `html`, `re`, `pathlib`, `datetime`).
`pyproject.toml`'s `cli` extra remains `["typer>=0.12", "rich>=13.0"]`,
unchanged.

## VERIFICATION

### Sandbox constraint (same as all 6 implementers hit)

This environment has **no network access**, so `typer`/`rich`/`httpx`/
`dnspython`/`pydantic` are not installable
(`pip install ... --break-system-packages` fails with "No matching
distribution found" for all of them). This means `app/cli/main.py`
itself (which imports `typer` and, transitively via
`app.engine.runner` → `app.engine.scanners.registry`, every concrete
scanner module) **cannot be imported or executed in this sandbox**,
and neither can `app/cli/commands/history.py` / `compare.py` (both
import `typer`). This is an environment limitation, not a code defect,
and matches exactly what every one of the 6 implementer handoffs
reported independently.

Given that constraint, verification here maximizes what's actually
executable: every module that doesn't require `typer`/`httpx` was
imported and run for real, together, against shared synthetic data —
which is everything except the typer-wrapper layer itself (`main.py`,
`commands/history.py`, `commands/compare.py`).

### EXECUTED

- **`python3 -m compileall -q app tests`** → **exit 0**, no output, on
  the full merged tree (all previously-existing code plus all 6 new
  submissions plus the integrated `main.py`/`registry.py`).
- **Import check**: `app.cli.models`, `app.cli.formatters.{base,json,
  sarif,html,csv}_formatter`, `app.cli.formatters.registry`,
  `app.cli.module_selection`, `app.cli.exit_codes`, `app.cli.config`,
  `app.cli.commands.{history_core,compare_core}` all import cleanly
  together with **zero** `typer`/`httpx`/`pydantic`/`dnspython`
  needed — confirms the engine-purity/stdlib-only boundary these
  modules were built to respect actually holds when combined, not just
  individually.
- **Each implementer's own manual test script, re-run against the
  merged tree** (not just re-run in isolation — same repo, same
  registry, same models):
  - `test_sarif_manual.py` — 11/11 assertions PASS (SARIF validity,
    rule/result cross-references, severity→level mapping, module
    attribution).
  - `test_html_formatter_manual.py` — 6/6 checks PASS (HTML validity
    via stdlib parser, severity ordering, XSS-payload escaping, failed
    module visible in the module table).
  - `test_csv_formatter.py` — CSV round-trips through `csv.reader`,
    module attribution correct.
  - `test_cli_history_and_compare_manual.py` — 22/22 checks PASS
    (missing/malformed history entries, index/filename resolution,
    path-traversal guard, compare new/resolved/unchanged, `load_report`
    error paths).
- **`resolve_modules()` against the real, current
  `MODULE_EXECUTION_ORDER`** (imported for real this time, not via the
  AST-extraction workaround the Prompt-4 submission used because it
  couldn't install `httpx`/etc — this sandbox has the same limitation,
  so I used the same AST-extraction technique, then additionally
  imported `app.cli.module_selection.resolve_modules` itself for real
  and drove it against that AST-extracted list): confirmed 23 modules,
  confirmed include/exclude/both-given/unknown-name cases all behave
  as documented, using the actual current registry contents.
- **Integrated option-resolution and exit-code logic, exercised
  directly** (since `main.py`'s own `scan()` can't run without
  `typer`, its two central pieces of *decision logic* — the
  flag-vs-config precedence merge, and `determine_exit_code` — were
  extracted and driven with the exact same code `main.py` contains):
  - Config `format`/`timeout` values used when no CLI flag given;
    explicit CLI flag overrides config — both directions verified.
  - `include_modules`/`exclude_modules` from config used when
    `--modules`/`--exclude-modules` aren't passed; explicit flag
    overrides config — both directions verified.
  - `determine_exit_code()` against real `CLIScanResult`/`ModuleResult`
    objects: all-modules-failed → exit 3 regardless of `--fail-on`;
    threshold met → exit 1; below threshold / no `--fail-on` → exit 0.
- **Full formatter + history + compare pipeline on one shared
  synthetic `CLIScanResult`** (2 modules, 2 findings, critical +
  medium severities): rendered successfully through all 4 registered
  formatters (`json` 1760 chars, `sarif` 2823 chars, `html` 5452
  chars, `csv` 206 chars); `--save`'s exact write path
  (`JSONFormatter().render(result)` → `~/.vulnscan/history/<ts>_<target>.json`
  shape) round-tripped through `history_core.list_scans`/`show_scan`
  by both index and filename; a second synthetic result compared
  against the first via `compare_core.compare_reports` correctly
  identified 1 new finding, 1 resolved finding, 1 unchanged finding.
- **Engine-purity grep**: `grep -rn "app\.db\|app\.api\|app\.models\|
  app\.repositories\|sqlalchemy\|fastapi" app/cli/` — zero real hits
  (only docstring prose *describing* the rule, no actual imports).
- **Repo-wide grep for stale `app.cli.main` references** outside
  `app/cli/` itself — none found.
- **TODO/FIXME grep** across all new `app/cli/` files — none found.

### NOT VERIFIED

- **`app/cli/main.py`, `app/cli/commands/history.py`,
  `app/cli/commands/compare.py` were never imported or executed in
  this environment** — all three require `typer`, which is not
  installable here (no network egress). `main.py` was therefore
  **statically reviewed** (traced by hand against every one of the 6
  handoffs' proposed diffs, syntax-checked with
  `python3 -m py_compile`, confirmed to type-check by inspection
  against the imports it needs) but not run. Every piece of actual
  *logic* `main.py` contains (config/flag precedence, module
  selection, exit-code determination, formatter dispatch, the
  `--save` write path) was independently verified for real per the
  EXECUTED section above — what's unverified is specifically the
  `typer` argument-parsing glue and `typer.testing.CliRunner`
  end-to-end behavior (e.g. that `--modules` really is repeatable on
  the command line, that `typer.Exit` codes propagate correctly
  through the actual CLI process).
- **No SARIF JSON-schema validator run** — carried over from
  `HANDOFF_cli_sarif.md`; `jsonschema` isn't installable here either.
  Structural assertions (required top-level keys, rule/result
  cross-references, `level` enum values) stand in for it, as that
  handoff already disclosed.
- **`vulnscan` script entry point** (`pyproject.toml`'s
  `[project.scripts]`) not exercised as an installed console script —
  requires `pip install -e .[cli]`, which needs network.

**Recommendation**: whoever next has an environment with network
access (or the `cli`+engine dependencies pre-installed) should, as a
final gate before merging, run:
```
pip install -e '.[cli]' httpx dnspython pydantic
python3 -m app.cli.main list-modules
python3 -m app.cli.main scan example.com --format json
python3 -m app.cli.main scan example.com --format sarif
python3 -m app.cli.main scan example.com --format html
python3 -m app.cli.main scan example.com --format csv
python3 -m app.cli.main scan example.com --save --fail-on high
python3 -m app.cli.main history list
python3 -m app.cli.main history show 0
python3 -m app.cli.main compare <report1.json> <report2.json>
```
against mocked scanners (same `MockTransport`/monkeypatch-registry
pattern used throughout this project), via `typer.testing.CliRunner`,
to close the one gap this integration pass couldn't reach.

## FILES CREATED

- `app/cli/formatters/sarif_formatter.py`
- `app/cli/formatters/html_formatter.py`
- `app/cli/formatters/csv_formatter.py`
- `app/cli/module_selection.py`
- `app/cli/exit_codes.py`
- `app/cli/config.py`
- `app/cli/commands/__init__.py`
- `app/cli/commands/history_core.py`
- `app/cli/commands/history.py`
- `app/cli/commands/compare_core.py`
- `app/cli/commands/compare.py`
- `tests/unit/cli/test_sarif_manual.py`
- `tests/unit/cli/test_html_formatter_manual.py`
- `tests/unit/cli/test_csv_formatter.py`
- `tests/unit/cli/test_cli_history_and_compare_manual.py`
- `HANDOFF_cli_integration.md` (this file)

## FILES MODIFIED

- `app/cli/main.py` — all 3 diffs (module-selection/exit-codes,
  config, history/save/compare) applied and merged into one coherent
  option-resolution flow, per §1–§3 above.
- `app/cli/formatters/registry.py` — 3 new formatters registered.

No other files modified. `pyproject.toml` unchanged (§5).

## KNOWN LIMITATIONS

1. `main.py` and the two `commands/*.py` typer-wrapper files are
   statically reviewed only, not executed — see NOT VERIFIED. All
   logic beneath them is executed and verified.
2. `--modules`/`--exclude-modules` still cost full execution time for
   excluded modules (post-hoc filtering) — deliberate, see §3.
3. No SARIF JSON-schema validation performed (sandbox has no network
   to install `jsonschema`) — carried over from the SARIF handoff.
4. `compare`'s identity key (`module_name`, `category`, `title`,
   `affected_url`) is a heuristic, not a guaranteed 1:1 match across
   scans — a stable finding ID is a schema addition worth considering
   later, per `compare_core.py`'s own docstring. Not invented here.
5. `list_scans` re-reads and re-parses every history file on every
   call — fine at expected local-CLI scale, not optimized for very
   large history directories.
6. CSV output is findings-only by design (module-level summary/errors
   are visible in `--format json` instead) — documented product
   choice from the CSV handoff, not revisited here.
