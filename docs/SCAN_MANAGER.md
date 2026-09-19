# SCAN_MANAGER.md — Scan Lifecycle & Orchestration Specification

> **This file did not exist in the repository before this pass.** It is
> cited by section number (`§1`–`§10`) throughout the existing codebase
> — `app/services/scan_manager/orchestrator.py`, every file under
> `app/scanners/`, `app/websocket/manager.py`, `app/config/settings.py`
> — as if it were an already-agreed spec, but no such file was ever
> actually committed to this repository (confirmed against both this
> clone and the canonical GitHub repo). Written now by Claude 1 (Scan
> Engine & Orchestration), per Claude 4's `TASK_HANDOFF_CLAUDE1_RETURN.md`
> task 3, reconstructed to match every existing citation exactly — the
> section numbers and their content below aren't a fresh design, they're
> a transcription of what the code already assumed this document said.
> Scope is strictly the scan lifecycle; anything about auth, targets,
> reports, or dashboard belongs in other owners' docs.

---

## §1. Ownership

The Scan Manager orchestrator (`app/services/scan_manager/orchestrator.py`,
`ScanManager` class) is the **sole orchestrator of the scan lifecycle**.
Scanner modules are invoked ONLY from here — no other code path may call
a scanner module directly.

## §2–§8. Orchestrator responsibilities

The orchestrator owns steps §3 (below), cancellation semantics (§4),
the WebSocket broadcast contract (§5), the module list and its
execution order (§6), CVE correlation's place in the pipeline (§7),
and general orchestration-level error handling (§8).

## §3. Scan lifecycle steps

1. **Creation** (`ScanManager.create_scan`): a `scans` row is created
   with status `PENDING` (or `SCHEDULED` if `scheduled_at` is set —
   One-time Scheduled Scan, added post-launch; see §3a below).
2–4. Orchestration begins as a background asyncio task
   (`run_orchestration`) — see ARCHITECTURE.md §5/§6 (ADR-0003: single
   backend process, no separate worker/queue) for why this is a
   plain `asyncio.create_task`, not a message queue job.
5. **CVE correlation**: after all modules have run, `technology_scanner`'s
   detected technologies are correlated against CVE data
   (`app.services.cve_intelligence.correlator.CVECorrelator`) — see §7.
   A failure in this step is isolated (caught, logged, and flips the
   scan to `COMPLETED_WITH_ERRORS`) rather than allowed to mark the
   whole scan `FAILED` — the 13 scanner modules' own findings are real
   and already committed regardless of whether CVE enrichment
   succeeds. (Fixed as part of "Better Scan Error Handling," see §8.)
6. **Risk scoring**: `overall_risk_score` on the `scans` row is
   computed via `app.services.risk_scoring.calculator.RiskEngineService`
   (RISK_SCORING.md §5) and persisted. Isolated the same way as step 5
   and for the same reason.
7–9. (Reserved / implicit in the loop — module execution, progress
   broadcasting, and the between-modules control-flag checks described
   in §4 all happen as part of steps 2–6 above, not as separate
   numbered steps of their own.)
10. **Report generation**: triggered eagerly for the normal
    `COMPLETED`/`COMPLETED_WITH_ERRORS` completion path only (both
    `json` and `pdf` formats, independently, so one format's failure
    doesn't block the other). `CANCELLED` and `FAILED` scans don't
    reach this step automatically, but a report can still be generated
    on demand via `POST /reports/{id}/generate` for any terminal-state
    scan.

### §3a. One-time Scheduled Scan (added post-launch, Claude 1)

Not a redesign of the steps above — `scheduled_at` on `POST /scans`
simply defers when step 2 begins. See API_CONTRACTS.md for the request
contract. Implemented as a plain `asyncio.sleep` ahead of the same
`run_orchestration` call (ADR-0003 compliant — no new worker/queue
service), tracked in the same background-task set Graceful Scan
Shutdown iterates over.

## §4. Cancellation and pause — checked between modules only

`cancellation_requested` and `pause_requested` are both **checked
between modules only, never mid-module**: a module that's already
running is always allowed to finish (up to
`SCAN_MODULE_TIMEOUT_SECONDS`) before a graceful Cancel or a Pause
actually takes effect. This is a deliberate, load-bearing design rule,
not an implementation gap — it means:

- **Cancel** (`POST /scans/{id}/cancel`) sets `cancellation_requested`;
  applied at the next between-modules checkpoint.
- **Stop** (`POST /scans/{id}/stop`, added post-launch) sets the same
  flag, but *additionally* force-cancels the in-flight module's
  asyncio task immediately, rather than waiting for the checkpoint.
  Same terminal outcome (`CANCELLED`) as Cancel — Stop is a faster
  path there, not a different result.
- **Pause** (`POST /scans/{id}/pause`, added post-launch) sets
  `pause_requested`, applied the same way at the next checkpoint,
  transitioning to status `PAUSED`.
- **Resume** (`POST /scans/{id}/resume`) is the one exception to
  "requested, applied later" — since a genuinely `PAUSED` scan has no
  in-flight module work to coordinate with, resuming is applied
  synchronously by the API route itself.

## §5. WebSocket broadcast contract

> "Broadcast channel: WebSocket topic scoped per scan_id ... Multiple
> browser tabs/clients may subscribe to the same scan; the manager
> broadcasts to all subscribers of that scan_id."

One topic per `scan_id`, fan-out to every current subscriber
(`app/websocket/manager.py`, `ScanWebSocketManager`). WS is a
**notification layer, not the source of truth** — `GET /scans/{id}` is
the fallback for a client that reconnects after a dropped WS
connection, and must report the exact same values a live broadcast
would have (see `app/services/scan_manager/progress.py`'s module
docstring). See API_CONTRACTS.md for the full message field list.

Optional sub-progress fields (`module_progress_percentage`,
`module_progress_completed`, `module_progress_total`) may additionally
appear on a `RUNNING` broadcast when the currently-running module
supports reporting progress within itself (currently only
`port_scanner`, via `ScanContext.report_progress` — see §9). These are
WS-only, best-effort, and NOT persisted to `scan.progress_percentage`
in the DB or reconstructable via `GET /scans/{id}` on reconnect — a
client that ignores them sees identical module-granularity progress to
before this existed.

Ticket issuance (`POST /scans/{id}/ws-ticket`) is a separate,
authenticated REST call — the WS handshake itself only validates the
ticket's authenticity/freshness/single-use, it does not re-check
authorization (that happens once, at issuance).

## §6. Scanner modules — fixed execution order (13 modules)

```
1.  dns_scanner
2.  port_scanner
3.  service_scanner
4.  technology_scanner
5.  header_scanner
6.  security_header_scanner
7.  tls_scanner
8.  robots_scanner
9.  directory_scanner
10. sensitive_file_scanner
11. sqli_scanner
12. xss_scanner
13. http_method_scanner
```

This order is intentional (e.g. `technology_scanner` runs before
`sqli_scanner`/`xss_scanner` so later modules can read prior results),
not alphabetical. See `app/scanners/registry.py`'s
`MODULE_EXECUTION_ORDER`.

## §7. CVE correlation

Downstream of whichever scanner module detected the {name, version}
pair, not exclusively `technology_scanner` — as of the service_scanner
real-enumeration work, `service_scanner`'s active protocol probes
(HTTP/Redis/Postgres/SSH banner parsing/etc., raw_data
["detected_technologies"]) are a second, independent source in the
same {name, version, category} shape `technology_scanner` produces
(raw_data["technologies"]). The orchestrator calls
`CVECorrelator.correlate()` once per source, tagging each call with a
`source_module` ("technology_scanner" or "service_scanner"); each
resulting `CVEMatch` carries that tag through to the Finding it
produces, so a CVE surfaced from a banner-detected OpenSSH version is
attributed to `service_scanner`'s scan_module row, not
`technology_scanner`'s. See
`app.services.cve_intelligence.correlator.CVECorrelator` and
CVE_CORRELATION.md for the matching methodology itself (NVD/CIRCL
lookup, confidence levels) — out of scope here.

## §8. Orchestration-level settings and error handling

`SCAN_MODULE_TIMEOUT_SECONDS` (default 60s): a module must never crash
the whole scan process — `_run_module_with_timeout` wraps every module
call and converts both a timeout and an uncaught exception into a
`ModuleResult` with `status=FAILURE`, never letting a single module's
bug propagate up and fail the entire scan.

**Better Scan Error Handling** (Claude 1, closed out via Claude 4's
`TASK_HANDOFF_CLAUDE1_RETURN.md` task 4): the same principle now
explicitly extends to the two downstream, post-module steps in §3 (CVE
correlation and risk scoring) — previously unprotected, meaning either
one throwing would mark the *entire* scan `FAILED` even though all 13
modules had already succeeded and their findings were already
committed. Both are now individually wrapped: a failure in either is
logged, rolls back any partial writes from that specific step, and
flips the scan to `COMPLETED_WITH_ERRORS` — an honest "something in
enrichment failed" signal — rather than discarding the user's real,
already-collected findings behind an opaque `FAILED`.

Any exception that escapes `_run_orchestration_inner` entirely (a
genuine orchestration-level bug, not a module or enrichment-step
failure) is still the one case that legitimately produces scan status
`FAILED`, via `run_orchestration`'s outer catch-all.

## §9. Scanner plugin interface

Every scanner module (`app/scanners/*.py`) implements `ScannerModule`
(`app/scanners/base.py`):

- **Input** (`ScanContext`): `target_value`, `target_type`,
  `resolved_ip`, `prior_results: dict[str, ModuleResult]` (keyed
  by module_name) — a module reads what it needs from prior modules'
  output via `prior_results`, never by importing another module
  directly (**Isolation**) — and `report_progress: Callable[[int,
  int], Awaitable[None]] | None`, set by the orchestrator immediately
  before `run()` is called. Optional: a module with no meaningful
  internal sub-steps just never calls it (identical behavior to before
  this field existed). `port_scanner` calls it roughly once per
  concurrency-sized batch of its port sweep (see §5's WS contract note
  on the resulting `module_progress_*` fields).
- **Output** (`ModuleResult`): `module_name`, `status`
  (`ModuleStatus.SUCCESS` / `FAILURE`), `raw_data`, `summary`,
  `findings: list[FindingCandidate]`, `error_message`.
- `name` is stable and matches both `scan_modules.module_name`
  (DATABASE_SCHEMA.md) and its entry in the §6 execution order.
- `run` is async and must respect the orchestrator's per-module
  timeout — a module must NOT implement its own competing top-level
  timeout.
- A module must call
  `app.security.target_validation.revalidate_before_connect` (see
  ThreatModel.md) before making its own outbound connection — the
  target was validated once at scan-creation time, but SSRF-relevant
  conditions (DNS rebinding, etc.) can change between then and when a
  given module actually runs.
- A module must not import or call another module directly (§9
  "Isolation" — see `app/scanners/http_client.py`'s citation).

## §10. Scanner registry

`app/scanners/registry.py`'s `REGISTRY` (module_name → instance) and
`MODULE_EXECUTION_ORDER` (an ordered array in configuration, not
hardcoded branching logic — adding a module later is additive, a
registry entry plus an order-list entry, not a code-path change).
