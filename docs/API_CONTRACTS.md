# API_CONTRACTS.md — Scan Lifecycle Endpoints (Claude 1's scope only)

> **This file did not exist in the repository before this pass**, and
> neither did `ARCHITECTURE.md`, `DATABASE_SCHEMA.md`, `RISK_SCORING.md`,
> `CVE_CORRELATION.md`, or `REPORT_SPECIFICATION.md` — all five are
> cited constantly throughout the codebase (by every workstream, not
> just mine) as if they were already-committed specs, but none of them
> exist anywhere in this repository or the canonical GitHub clone. This
> is a systemic gap, not specific to scan endpoints — **flagged here
> for Claude 4** to decide how the rest of the team's citations of
> those five files should be resolved; I have not attempted to write
> them, since they cover ground I don't own (dashboard aggregates,
> report rendering, the full DB schema, risk-scoring formula, CVE
> matching methodology).
>
> This document covers ONLY the endpoints in `app/api/v1/scans.py` —
> the scan lifecycle, which is my ownership area. Auth (`/auth/*`),
> targets (`/targets/*`), dashboard (`/dashboard/*`), and reports
> (`/reports/*`) belong in sections written by their respective owners.
> Written by Claude 1 per Claude 4's `TASK_HANDOFF_CLAUDE1_RETURN.md`
> task 3. Version tag below (`v1.0.5`) matches what's already cited
> in-code (`app/schemas/scan.py`, `app/api/v1/scans.py`) so those
> existing citations resolve to something real now.

**Version: v1.0.5** (scan-lifecycle section; versioning for the rest of
the API is whatever its owning section establishes)

---

## 1. Scan statuses

| Status | Terminal? | Meaning |
|---|---|---|
| `PENDING` | No | Created, orchestration not yet started (either just created with no `scheduled_at`, or a `SCHEDULED` scan whose time has arrived and is now waiting for a concurrency slot — see §6 Scan Queue). |
| `SCHEDULED` | No | Created with a future `scheduled_at`; orchestration deferred until then. |
| `RUNNING` | No | Actively executing scanner modules. |
| `PAUSED` | No | Pause requested and applied; no module progress occurring. Can transition back to `RUNNING` via Resume, or to `CANCELLED` if cancelled while paused. |
| `COMPLETED` | Yes | All modules ran, CVE correlation and risk scoring both succeeded with no errors. |
| `COMPLETED_WITH_ERRORS` | Yes | All modules ran, but at least one module failed/timed out, OR CVE correlation, OR risk scoring hit an error (SCAN_MANAGER.md §8, "Better Scan Error Handling") — findings from every module that DID succeed are still present and real. |
| `CANCELLED` | Yes | Stopped via Cancel or Stop (graceful or hard — same terminal state either way, see §4 below), or a `SCHEDULED` scan cancelled before it ever started. |
| `FAILED` | Yes | A genuine orchestration-level error (not a module or enrichment-step failure — those produce `COMPLETED_WITH_ERRORS` instead), or the process was interrupted mid-scan by Graceful Scan Shutdown. |

## 2. `POST /scans` — create a scan

**Request:**
```jsonc
{
  "target_id": "uuid",
  "scheduled_at": "2026-08-01T12:00:00Z"  // optional; omit for immediate start
}
```
`scheduled_at` must be in the future (422 otherwise). Response `status`
is `SCHEDULED` if set, `PENDING` if omitted (unchanged pre-existing
behavior).

**Response `201` — `ScanSummaryResponse`:**
```jsonc
{
  "id": "uuid",
  "target_id": "uuid",
  "status": "PENDING",              // or "SCHEDULED"
  "progress_percentage": 0,
  "created_at": "2026-07-29T10:00:00Z",
  "created_by": "uuid",             // owner — see §7
  "scheduled_at": null,             // or the requested timestamp
  "queue_position": null            // see §6
}
```
Errors: `404` unknown `target_id`; `422` invalid `scheduled_at`; `429`
rate-limited (ThreatModel.md).

## 3. `GET /scans` — list scans

Query params: `status`, `target_id`, `page`, `page_size`, `sort`
(prefix `-` for descending, only `created_at` supported — `422` for
anything else). Returns `PaginatedResponse<ScanSummaryResponse>` (same
item shape as §2's response). `422` if `sort` isn't `created_at`/`-created_at`.

## 4. `GET /scans/{id}` — full scan detail

**Response `200` — `ScanDetailResponse`:**
```jsonc
{
  "id": "uuid",
  "target": { "id": "uuid", "value": "example.com", "target_type": "domain", "created_at": "..." },
  "status": "RUNNING",
  "progress_percentage": 38,
  "current_module": "tls_scanner",
  "overall_risk_score": null,       // null until scoring runs (see §1)
  "started_at": "2026-07-29T10:00:05Z",
  "completed_at": null,
  "created_by": "uuid",
  "modules": [ { "module_name": "dns_scanner", "status": "COMPLETED", "summary": "...", "error_message": null }, "..." ],
  "findings": [ { "id": "uuid", "module_name": "...", "category": "...", "title": "...", "description": "...", "severity": "high", "cvss_score": 7.5, "cves": [ { "cve_id": "CVE-2024-...", "cvss_score": 9.8, "confidence": "high" } ] } ],
  "ports": [ "..." ], "services": [ "..." ], "technologies": [ "..." ],
  "elapsed_seconds": 42,
  "eta_seconds": 87,
  "modules_completed": 5,
  "modules_total": 13,
  "scheduled_at": null,
  "queue_position": null
}
```
`404` if the scan doesn't exist.

## 5. `GET /scans/{id}/findings` — paginated findings for one scan

Query params: `severity`, `page`, `page_size`. `404` if the scan
doesn't exist.

## 6. Scan control endpoints

All four: `404` unknown scan. All produce `ScanControlResponse` (Stop/
Pause/Resume) or `ScanCancelResponse` (Cancel, kept as its original,
narrower shape for backward compatibility):
```jsonc
// ScanControlResponse
{ "id": "uuid", "status": "CANCELLED", "cancellation_requested": true, "pause_requested": false }
// ScanCancelResponse (Cancel only)
{ "id": "uuid", "status": "CANCELLED", "cancellation_requested": true }
```

| Endpoint | Precondition (else `409`) | Effect |
|---|---|---|
| `POST /scans/{id}/cancel` | not already terminal | Graceful — checked between modules only (§4 in SCAN_MANAGER.md). |
| `POST /scans/{id}/stop` | not already terminal | Same as Cancel, plus force-cancels the in-flight module's task immediately. Same terminal state (`CANCELLED`) as Cancel, just faster. |
| `POST /scans/{id}/pause` | must be `RUNNING` | Requested, applied at next between-modules checkpoint → `PAUSED`. |
| `POST /scans/{id}/resume` | must be `PAUSED` | Applied synchronously → `RUNNING`. |

**UI guidance (my own recommendation, not a requirement):** Stop and
Cancel produce the identical outcome; Stop is never slower and
sometimes faster. Consider surfacing only Stop in the UI, or keeping
Cancel as a secondary/advanced action rather than a co-equal button.

**Known gap, not yet resolved:** ownership enforcement (403 if the
caller neither created the scan nor holds `control_any_scan`) is
written and verified but not yet merged, pending Claude 2's RBAC files
and Claude 5's integration work. Until that lands, all four endpoints
accept any authenticated user.

## 7. `created_by` field

Present on `ScanSummaryResponse` and `ScanDetailResponse` (added by
Claude 1 in response to a direct frontend request — see git history/
prior handoff notes for the exact date). Lets a client decide
client-side whether to render owner-only actions before the
server-side RBAC enforcement above lands.

## 8. `POST /scans/{id}/ws-ticket` — WebSocket subscription ticket

`201` — `{ "ticket": "opaque-string", "expires_in": 30 }`. `404` if the
scan doesn't exist. See SCAN_MANAGER.md §5 for how the ticket is then
used to open the WS connection, and its message shape.

## 9. WebSocket message shape (`ScanSocketMessage`)

Flat JSON, no envelope — sent directly via `websocket.send_json`, one
message per broadcast:

```typescript
interface ScanSocketMessage {
  scan_id: string;
  status: "PENDING" | "SCHEDULED" | "RUNNING" | "PAUSED" |
          "COMPLETED" | "COMPLETED_WITH_ERRORS" | "CANCELLED" | "FAILED";
  progress_percentage: number;
  current_module: string | null;
  modules_completed: number;
  modules_total: number;
  target_value: string | null;
  elapsed_seconds: number | null;
  eta_seconds: number | null;
  queue_position: number | null;
  // Optional -- present only on a RUNNING broadcast fired mid-module by
  // a scanner that supports sub-progress (currently only port_scanner,
  // via ScanContext.report_progress; see SCAN_MANAGER.md §5/§9). A
  // client that doesn't handle these three fields can ignore them
  // entirely and behaves exactly as before they existed -- they're
  // supplementary to, not a replacement for, progress_percentage.
  module_progress_percentage?: number;
  module_progress_completed?: number;
  module_progress_total?: number;
}
```

**Null/zero semantics** (identical logic to `GET /scans/{id}`'s fields
of the same name — same shared helper, `app/services/scan_manager/
progress.py`, so WS and polling-fallback can never disagree):

- `elapsed_seconds`: `null` before the scan has started (`PENDING`/
  `SCHEDULED`); counts up in real time while `RUNNING`; frozen (not
  incrementing) while `PAUSED`; fixed at final value once terminal.
- `eta_seconds`: `null` before any module has finished (not enough
  data for even a rough estimate) or while `PENDING`/`SCHEDULED`/
  `PAUSED`; a real, live extrapolation (average of already-finished
  modules' actual durations × remaining count) while `RUNNING`;
  exactly `0` once terminal.
- `queue_position`: `null` unless `status === "PENDING"` AND a
  concurrency slot isn't free yet (Scan Queue Improvements); 1-indexed
  when present.

## 10. Scan Queue Improvements

Single-process, in-process FIFO admission gate (`app.services.
scan_manager.queue.ScanConcurrencyGate`) — caps concurrently `RUNNING`
scans at `SCAN_MAX_CONCURRENT_SCANS` (default 3). A scan beyond the
limit stays `PENDING` with `queue_position` set; no new status value
was introduced for "queued" — it's `PENDING` + a non-null
`queue_position`, not a separate state.
