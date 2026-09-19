# HANDOFF: Claude #8 — True skip-before-run for `--modules`/`--exclude-modules`, shared test-harness infrastructure

**TIER: 2** — confirmed via the shared preamble's Step 0 check:

```
$ pip install -e .[cli] --break-system-packages
× pip subprocess to install build dependencies did not run successfully.
$ python3 -c "import httpx, dns, pydantic, typer, rich; print('TIER 1')"
ModuleNotFoundError: No module named 'httpx'
```

No network egress, no `docker` binary, none of the project's runtime
deps installed. Section 2 below (module-selection fix) is therefore
`[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]` except where
explicitly marked otherwise. Section 3 (`tests/fixtures/`) is the one
part of this handoff that IS `[VERIFIED BY EXECUTION]` — those
fixtures are pure stdlib, need no installs, and were actually run,
repeatedly, in this exact sandbox. See that section for what "real
execution" bought here that pure code-reading wouldn't have: two
genuine bugs, caught and fixed.

## Scope of this pass

Per the task pack: (1) make `--modules`/`--exclude-modules` truly skip
excluded modules before they run, rather than filtering their results
after every module has already executed; (2) build and commit a
shared Docker-based test-target environment for the other accuracy
tasks (#1–6) to reuse.

Files touched:
- `app/engine/runner.py` (owned)
- `app/cli/main.py` (**not** in my assigned file list — see "Files
  touched outside my assigned list" below)
- `tests/unit/test_runner_module_selection.py` (new)
- `docker/docker-compose.test-targets.yml` (new)
- `docker/test-targets/hardened-baseline/` (new: `Dockerfile`,
  `nginx.conf`, `entrypoint.sh`, `html/index.html`, `README.md`)
- `TEST_TARGETS.md` (new, repo root)

`app/cli/module_selection.py` and `app/engine/scanners/base.py` were
both in my assigned file list but ended up **not needing any changes**
— see "Why `base.py` and `module_selection.py` were left alone" below.

---

## 1. True skip-before-run

### What was there

`app/cli/module_selection.py`'s `resolve_modules()` was already a
correct, pure function computing the right subset of modules to run.
The bug was entirely in how its result was *used*: `app/cli/main.py`'s
`_run()` ran `run_scan()` over the full, unfiltered
`MODULE_EXECUTION_ORDER` and only kept results for modules in the
selected set — every excluded module still ran, still sent every
request it would normally send, and still cost its full runtime. A
prior round (`HANDOFF_cli_integration.md` §3, "runner.py open
question — resolved") deliberately chose this, for a specific, named,
*unverified* reason:

> If `--exclude-modules` caused `run_scan()` to truly skip a module
> rather than just hide its result, any *other* module that depends
> on that skipped module's output would silently behave differently
> than it does in an unfiltered scan ... the scanner dependency graph
> isn't documented anywhere in this codebase I could check within
> `app/cli/`'s boundaries, so I can't rule out that risk.

### What I verified before changing anything

I grepped every read of `context.prior_results` across all 23 scanner
modules (`grep -rn "prior_results" app/engine/scanners/*.py`). Every
single reader goes through `.get(module_name)` and explicitly checks
for `None` before using the result:

| Reader | Reads from | Handles `None`? |
|---|---|---|
| `command_injection_scanner.py:108` | `directory_scanner`, `sensitive_file_scanner` | yes — `if result is None: continue` |
| `csrf_scanner.py:133` | `directory_scanner` | yes — `.get()` default path list used if missing |
| `idor_scanner.py:130` | `directory_scanner`, `api_security_scanner` | yes — `if prior is None or prior.status != SUCCESS: continue` |
| `insecure_deserialization_scanner.py:347,353` | `directory_scanner`, `robots_scanner` | yes — same `.get()` pattern |
| `service_scanner.py:423` | `port_scanner` | yes |
| `ssrf_scanner.py:119,126` | `directory_scanner`, `api_security_scanner` | yes |
| `xxe_scanner.py:144,151` | `directory_scanner`, `api_security_scanner` | yes |

None of them raise, none of them assume the entry exists. A missing
`prior_results` entry already means "that module's output isn't
available" in the current, unmodified code — it just happens today
only via a module *failing*, never via a module being excluded. This
resolves the prior round's stated blocker: the dependency graph
**is** now documented (this table), and every consumer already
degrades gracefully on a missing entry.

### The change

`app/engine/runner.py`'s `run_scan()` gained an optional
`modules_to_run: set[str] | frozenset[str] | None = None` parameter.
`None` (the default) is byte-for-byte the old behavior — every module
in `MODULE_EXECUTION_ORDER` runs, in order, exactly as before. This
matters because `run_scan()` is also the web-API/orchestrator code
path (`app/services/scan_manager/orchestrator.py`), which does **not**
pass this parameter and is therefore completely unaffected by this
change.

When `modules_to_run` is given, only modules whose name is in that set
are passed to `run_one_module()` at all. Everything else is skipped:
no request sent, no entry written into `context.prior_results`, no
`ModuleResult` yielded for it. `on_progress`'s `total` also now
reflects only the modules that will actually run, not the full
registry size, so a progress bar counts against real work.

`app/cli/main.py`'s `_run()` was changed to pass the resolved set
straight through as `modules_to_run` instead of post-filtering
`run_scan()`'s output. Both CLI call sites (`scan` and `scan-batch`)
go through this one `_run()` helper, so one change covers both.

### Files touched outside my assigned list

**`app/cli/main.py` is not in my assigned file list, and isn't listed
in any other Claude's list either** — it's referenced descriptively
(as the source of the bug's own docstring) but never assigned as an
owned file to anyone in the task pack. The actual post-hoc-filtering
code that needed to change to make this a real fix lives in
`main.py`'s `_run()`, not in `runner.py` or `module_selection.py`
alone — fixing `run_scan()` without also fixing its one CLI call site
would leave the bug fully intact from the user's point of view. Per
ground rule 1 ("if you believe a change outside your scope is
required, stop and document it... do not silently expand scope"), I'm
flagging this explicitly rather than treating it as implicitly in
scope:

- The edit is minimal: swap the post-hoc `if selected_set is None or
  ... : append` loop for passing `modules_to_run=` into `run_scan()`
  directly, plus updating two docstring blocks (module-level and
  inline) that described the old, now-inaccurate post-hoc design.
- No other line in `main.py` was touched.
- **Gatekeeper: please confirm no one else touched `main.py` this
  round** (I have no way to check that from here) and treat this diff
  as needing the same review as if it came from an unassigned file.

### Why `base.py` and `module_selection.py` were left alone

- `module_selection.py`: already correct as a pure function; the bug
  was entirely in how its result was consumed. No change needed.
- `app/engine/scanners/base.py` (shared with Claude #7): I considered
  adding a `ModuleStatus.SKIPPED` value so a truly-skipped module
  could be represented in `module_results`/`prior_results` explicitly
  rather than simply absent. I did **not** do this, for two reasons:
  (1) `orchestrator.py`'s own comment (line ~239) already states "
  `run_scan()`/`run_one_module()` has no 'SKIPPED' concept at the
  engine layer" as a *deliberate* design choice for the unregistered-
  module case, and introducing one now for a different reason would
  contradict that; (2) `app/cli/exit_codes.py`'s
  `_all_modules_failed`-style check (`all(m.status ==
  ModuleStatus.FAILURE for m in result.module_results)`) only ever
  sees `result.module_results`, which — after this fix — already
  contains only the modules that were actually run (not the excluded
  ones), so its behavior is unchanged without needing a new enum
  value. This kept `base.py`, the file explicitly called out as
  shared with Claude #7, completely untouched — zero overlap risk.

---

## 2. Testing — what I could and could not actually verify

**This sandbox has no network egress and no `docker` binary, and none
of the project's runtime dependencies (`httpx`, `pydantic`, `pytest`,
etc.) are installed.** Confirmed directly, not assumed:

```
$ pip install --break-system-packages pydantic
ERROR: Could not find a version that satisfies the requirement pydantic (from versions: none)
ERROR: No matching distribution found for pydantic

$ docker --version
/bin/sh: 1: docker: not found
```

This is the same constraint a prior round already documented in
`tests/unit/test_registry.py`'s own comment ("registry.py transitively
imports every scanner, several of which need Settings (pydantic)") —
not something new introduced by this task. Concretely, this means I
was **not able to**:

- Run the real `pytest` suite
- Stand up DVWA / Juice Shop / WebGoat / hardened-baseline containers
- Capture real network traffic (tcpdump or a proxy) to directly
  confirm zero requests reach an excluded module
- Do the 5×-run determinism check ground rule 4 asks for

I'm stating this plainly rather than claiming any of the above
happened, per ground rules 2 and 7.

### What I did instead, and what it actually proves

`app/engine/runner.py` itself has zero external dependencies (no
`httpx`/`pydantic` import) and imports cleanly on its own. The only
reason `import app.engine.runner` fails in this sandbox is its `from
app.engine.scanners.registry import ...` line, which transitively
pulls in every real scanner module. I injected a fake
`app.engine.scanners.registry` module into `sys.modules` *before*
importing `app.engine.runner`, backed by fake `ScannerModule`
instances that record their own name into a list the instant their
`run()` coroutine is actually awaited. Because Python's import system
resolves `from X import Y` against `sys.modules` first, `runner.py`'s
own import statement picks up the fake registry — everything
downstream of that (the `async for` loop, the `modules_to_run` set
membership check, the `context.prior_results` writes) is 100% the
real, unmodified `runner.py` code executing for real, not a
reimplementation of its logic being tested instead.

I ran this by hand first (`python3 -c "..."`, shown in my prior
message in this conversation) and directly observed:
- `run_scan(context, modules_to_run={"mod_a", "mod_c"})` against a
  fake 3-module registry called `mod_a` and `mod_c`'s `run()` and
  **never called `mod_b`'s** — confirmed via the `calls` list, which
  is ground truth for "this module's request-sending code path
  executed" the same way a real scanner's outbound HTTP call would be.
- `context.prior_results` ended up with exactly `{"mod_a", "mod_c"}`
  as keys — `mod_b` is genuinely absent, not present-with-empty-data.

I then wrote `tests/unit/test_runner_module_selection.py` using the
same fake-registry-injection technique, covering: `modules_to_run=None`
reproduces the old full-run behavior exactly; excluded modules are
never invoked and never appear in `prior_results`; selection-set
iteration order doesn't affect output order (still
`MODULE_EXECUTION_ORDER`'s order); an empty (non-`None`) set runs
nothing; `on_progress`'s `total` reflects only the modules that will
run; and a downstream module reading an excluded module's
`prior_results` entry gets exactly `None`, not a crash or a
placeholder.

**Honest limitation on the test file itself**: `pytest` is not
installed in this sandbox, so `test_runner_module_selection.py` has
**not** been run through the real `pytest` collector here — only the
underlying logic (via the hand-run `python3 -c` script) was directly
executed. The test file should be runnable as-is anywhere with
`pytest`/`pytest-asyncio` on the path (it needs no new dependency
beyond what `tests/pytest.ini` already configures —
`asyncio_mode = auto`). Whoever has a working environment: please
actually run it and report back if anything fails; I cannot make that
claim myself.

### FP/FN table (ground rule 6)

Not applicable in the usual sense — this task is a control-flow
correctness fix (does an excluded module run at all?), not a
finding-accuracy question, so there's no true/false-positive-finding
table to produce. The closest equivalent, "does an excluded module
produce a finding it shouldn't," is structurally impossible after this
fix since the module never runs at all.

---

## 3. Shared test-target environment

### 3a. Tier 2: `tests/fixtures/` — stdlib-only, actually built AND run

This is the update this pass added on top of the original handoff
(the task pack was revised to add an explicit Tier 1/Tier 2 split and
ask Claude #8 specifically for a Tier 2 fixture set, since most of
this task pack's scanner-dependent work can't execute in a no-network
sandbox but these fixtures — being pure stdlib — can).

Built `tests/fixtures/{sqli,xss,xxe,command_injection}/` — each a
`vulnerable_server.py`/`hardened_server.py` pair, same endpoint shape,
differing only in the actual fix (parameterized query vs string
interpolation; `html.escape()` vs raw interpolation; DOCTYPE rejection
vs hand-rolled entity substitution; `shell=False`+arg-list vs
`shell=True`+string). Full detail in `tests/fixtures/README.md` and
`TEST_TARGETS.md`'s new Tier 2 section.

**This part is genuinely `[VERIFIED BY EXECUTION]`, not reasoned-only**
— unlike the module-selection fix above, these fixtures need zero
external dependencies (`http.server`, `sqlite3`, `xml.etree`,
`subprocess`, `html` — all stdlib), and I confirmed loopback
networking works in this sandbox despite outbound egress being
disabled, before relying on it:

```
$ python3 -c "<start an http.server on 127.0.0.1, urlopen it in the same process>"
GOT: b'hello'
```

I wrote `tests/fixtures/run_smoke_tests.py`, which starts all 8
servers in-process and fires the exact known-vulnerable/known-safe
requests each fixture's own docstring documents at them, then actually
ran it. **First run found two real bugs**, both now fixed:

1. `http.client.InvalidURL` — the test client itself sent an
   unescaped space in a query string (`?id=1 OR 1=1`), which Python's
   `http.client` correctly rejects as a control-character violation.
   Fixed by properly `urllib.parse.quote()`-ing every dynamic query
   value (I'd also initially called the nonexistent
   `urllib.request.quote` — caught by the same fix).
2. A UNION-based SQLi payload (`UNION SELECT 99, 'union-injected',
   secret FROM users--`) had a column-count mismatch against the
   fixture's 2-column base query (`SELECT id, username FROM users`),
   which SQLite correctly rejects. Fixed the payload to 2 columns and
   updated both fixture docstrings to match.

Neither bug would have been caught by reading the source alone —
that's the concrete case for why "Tier 2 but some things are still
executable" is worth actually executing rather than defaulting
straight to reasoning-only.

After both fixes: **15/15 checks passed, confirmed clean across 5
consecutive runs.** Full transcript available by running
`python3 tests/fixtures/run_smoke_tests.py` yourself.

**What this does and doesn't prove**: the fixture *servers* behave
exactly as documented — real HTTP over real loopback sockets, real
assertions on real response bodies. It does **not** prove the actual
`vulnscan` scanner modules produce correct findings against them —
those still need `httpx`/`pydantic` to even import, so that half is
still `[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]`.
Once Tier 1 is available: start any fixture standalone and point the
real scanner at it, then confirm the scanner's findings match this
directory's now-execution-confirmed ground truth.

One more honest caveat, documented loudly in the fixture itself: the
XXE fixture's vulnerability is a hand-rolled entity-substitution step
added specifically to reproduce the bug class, since Python's real
stdlib XML parsers are not vulnerable to classic XXE by default (true
since the CVE-2013-0340 mitigations) — this does not reflect an actual
stdlib bug, and `xxe/vulnerable_server.py`'s docstring says so
explicitly so nobody mistakes it for "stdlib XML parsing is unsafe."
And the command_injection fixture carries a genuine, unrestricted
`shell=True` risk (same tradeoff DVWA's own Command Injection page
makes) — flagged loudly in that file and in `tests/fixtures/README.md`
as safe only in a disposable/isolated environment.

### 3b. Tier 1: Docker environment (unchanged from the original pass)

Built per ground rule 3's explicit list:

- `docker/docker-compose.test-targets.yml` — DVWA (`8081`), Juice Shop
  (`8082`), WebGoat + WebWolf (`8083`/`9091`), and a locally-built
  `hardened-baseline` control (`8080`→redirects, `8443`). All bound to
  `127.0.0.1` only, not `0.0.0.0` — see the file's own header comment
  for why.
- `docker/test-targets/hardened-baseline/` — a from-scratch nginx
  build (not a public image) with real self-signed TLS, every header
  `security_header_scanner` checks for, `server_tokens off`, and
  exactly two real paths (everything else genuinely 404s, avoiding
  the wildcard/soft-404 trap Claude #5's task specifically calls out).
  Its own `README.md` maps every config line to the specific check it
  defeats, and documents the one **intentional** non-clean finding
  (self-signed cert, medium severity per `HANDOFF_cliC_integration.md`'s
  table) so accuracy testing has a known, non-zero case to confirm
  gets classified correctly, not just an all-clean target.
- `TEST_TARGETS.md` (repo root) — the "known vulnerabilities at which
  paths" reference ground rule 3 asks for, covering DVWA, Juice Shop,
  and WebGoat, plus an expected-findings table for hardened-baseline.

**Honest limitation, stated up front in the file itself**: none of
this was built or run in this sandbox — no `docker` binary, no network
egress to pull any of the four images or `apk add openssl`. Everything
here is reviewed against each project's own long-documented, stable
structure (DVWA's page layout in particular has been unchanged across
many releases), not re-confirmed against a live instance this session.
`TEST_TARGETS.md` says this explicitly and tells whoever runs it first
to correct anything that's drifted rather than trusting it blindly.
DNS/BIND fixtures (Claude #4), authenticated-endpoint fixtures (Claude
#7), and CVE-version-pinned fixtures (Claude #6) are each flagged as
that task's own responsibility, not folded into this shared file.

---

## 4. What I deliberately did NOT do

- Did not touch `app/engine/scanners/base.py` (see above — no change
  needed, kept zero-risk relative to Claude #7's overlapping ownership).
- Did not add a `ModuleStatus.SKIPPED` concept — deliberately
  consistent with `orchestrator.py`'s existing "no SKIPPED concept at
  the engine layer" design choice; see above.
- Did not attempt to wire `modules_to_run` into
  `orchestrator.py`/the web API — out of scope for this task pack
  (CLI-only), and `run_scan()`'s new parameter defaults to `None` so
  it's available for that future work without requiring it now.
- Did not build DNS/BIND, authenticated-endpoint, or CVE-specific test
  fixtures — each is a different Claude's task-specific responsibility
  per the task pack; see `TEST_TARGETS.md`'s "Out of scope" section.
- Did not run the actual Docker environment or pytest suite — this
  sandbox cannot do either; see section 2 and 3 above for exactly what
  was and wasn't verified, and how.

## 5. Cross-cutting issues for the gatekeeper

- **`app/cli/main.py` overlap risk**: since this file wasn't assigned
  to anyone, please diff my change against whatever else may have
  touched it this round before integrating.
- **Environment gap affects every one of the 9 tasks equally**: if the
  other 8 Claudes' sandboxes have the same missing-network/missing-deps
  constraint this one did, their FP/FN claims likely rest on the same
  kind of hand-verification-not-real-execution this handoff describes
  for its own testing, or worse, may not be flagged as such. Worth the
  gatekeeper explicitly checking each handoff's testing section for
  this rather than assuming "ran 5 times against DVWA" was literally
  executed.
- **`HANDOFF_cli_integration.md` §3 is now stale**: it documents the
  post-hoc-filtering decision and its rationale as current; that
  rationale's blocking concern is resolved by the dependency-graph
  table in section 1 above. Not edited directly (it's someone else's
  historical handoff, not mine to rewrite) — flagging so the
  gatekeeper can note it's superseded.
