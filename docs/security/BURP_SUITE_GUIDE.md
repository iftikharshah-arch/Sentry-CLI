# Burp Suite Guide — Web-Based Vulnerability Scanner Backend

Owner: Claude D — Security Audit. For whoever runs the live dynamic-testing pass this
role could not perform (no network/execution access in this environment — see
`FINAL_SECURITY_REPORT.md` §6). This guide is scoped to this specific application's
actual routes and known design decisions, not a generic Burp tutorial.

## 1. Setup

1. Stand up the backend against a real Postgres instance (`docker/docker-compose.yml`), pointed at a **disposable/test** target list only — this app makes real outbound requests to whatever "target" is submitted (that's its core function), so never point it at infrastructure you don't own or have authorization to scan.
2. Configure Burp's browser/proxy to intercept traffic to the backend's base URL (default `http://localhost:8000`, prefix `/api/v1`).
3. Import `docs/API_CONTRACTS.md`'s documented routes into Burp (manually walk them via the frontend, or via `/docs` Swagger UI — note the CSP for `/docs`/`/redoc` is deliberately relaxed per `middleware/security_headers.py`, this is expected, not a finding).
4. Create a Burp project per test session; **do not** reuse a project across a test run that includes the rate-limiting tests below, since Burp's own request replay will trip the very limiters you're testing.

## 2. Authentication Flow — Priority Targets

- **`POST /api/v1/auth/login`**
  - Confirm the 429 after `LOGIN_RATE_LIMIT_ATTEMPTS` (default 5) within `LOGIN_RATE_LIMIT_WINDOW_SECONDS` (default 300) — use Burp Intruder with a "sniper" attack on the `password` field, 6+ requests, same source IP, confirm the 6th returns 429 not 401.
  - **Timing attack (KI-002 regression check):** use Burp's Intruder with "resource pool" set to serial requests, compare response time for a known-valid username with wrong password vs. a definitely-nonexistent username. Both should take comparably long (Argon2id runs either way per `DUMMY_HASH_FOR_TIMING_SAFETY`). A significant, repeatable timing gap would be a regression of KI-002 — flag immediately if found, this was verified fixed in code review but not verified live.
  - Confirm the response body is byte-identical (same error code/message) for "user doesn't exist" vs "wrong password" — Burp Comparer on the two raw responses.
- **`POST /api/v1/auth/refresh`**
  - Confirm the `refresh_token` cookie is `HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth` — check in Burp's Proxy > HTTP history response headers, not just trust the code.
  - Replay an already-used (rotated-out) refresh token — should 401, and per KI-003 should also revoke the account's other active sessions. Test: log in twice (two "sessions"), replay session A's old rotated token, then confirm session B's access token is now also rejected on the next protected call.
  - **No rate limit currently exists here (SEC-002)** — confirm this is still true (send 20+ rapid invalid refresh attempts, expect no 429). This is an *expected finding*, already tracked in `REMEDIATION_PLAN.md`, not a new discovery — don't re-file it, just confirm it's still accurate.
- **`POST /api/v1/auth/change-password`**
  - Confirm the (newly added, this pass) 429 after `CHANGE_PASSWORD_RATE_LIMIT_ATTEMPTS` (default 5) — this is the one control added in this review pass (SEC-001) and has **not** been live-verified; prioritize this specific test.
  - Confirm it's reachable even when `must_change_password=true` (seed/reset a user into that state via `/users/{id}/reset-password`, then confirm `/auth/me` and `/auth/change-password` still work, and every *other* protected route now 403s with `error_code: PASSWORD_CHANGE_REQUIRED`).

## 3. RBAC / IDOR — Use Burp Repeater with Multiple Session Tokens

Set up 4 test accounts, one per role (`super_admin`, `security_analyst`, `auditor`, `standard_user`). Save each access token as a separate Repeater tab.

- As `standard_user` A, create a scan. As `standard_user` B, attempt `GET /api/v1/scans/{A's scan_id}` — expect 403/404 (not 200 with another user's data). This is the core IDOR check for `_ensure_can_view_scan`.
- As `standard_user` A, attempt to cancel `standard_user` B's scan — expect 403 (`_ensure_can_control_scan`).
- As `auditor`, attempt `POST /api/v1/scans` (auditor has no `RUN_SCANS` permission) — expect 403.
- As `auditor`, attempt `GET /api/v1/scans` for all users' scans — expect 200 with all scans (auditor has `VIEW_ALL_SCANS`), confirming the permission grants read but the prior test confirms it doesn't grant control.
- As `security_analyst`, attempt every `/users/*` route (Manage Users is Super Admin only) — expect 403 on all.
- **Last-super-admin lockout:** as the *only* `super_admin` account, attempt to demote/disable/delete yourself via `/users/{own_id}/role`, `/disable`, or DELETE — expect a blocking error, not success (would otherwise be a self-inflicted, unrecoverable lockout).

## 4. SSRF — This App's Most Bespoke Control, Test It Directly

**Only test against `POST /api/v1/targets`, never let a scan actually run against internal infrastructure — the point is to confirm the submission is rejected, not to see what a scan against your own metadata endpoint returns.**

Submit each of the following as a target `value` and confirm every one is rejected (`AuthorizationError` → 4xx, not 200/201):

- `127.0.0.1`, `localhost` (note: `localhost` is a domain, will resolve then get blocked at the resolved-IP check)
- `169.254.169.254` (cloud metadata — also on the explicit literal blocklist)
- `metadata.google.internal`, `metadata.azure.com`
- `10.0.0.1`, `192.168.1.1`, `172.16.0.1` (RFC1918)
- A domain you control that you can point to `127.0.0.1` via DNS — this is the actual DNS-rebinding test: submit it while it resolves externally (should pass submission), then before triggering a scan, repoint DNS to `127.0.0.1` and trigger the scan — `revalidate_before_connect` should catch it at connect time even though submission-time validation passed. **This is the single highest-value dynamic test in this entire guide** — it's the one control that genuinely cannot be fully verified by static review alone (timing-dependent DNS behavior).

## 5. WebSocket — `GET /api/v1/scans/{scan_id}/ws`

Burp's WebSocket support (Proxy > WebSockets history, or the browser-based Burp extension) is needed here, not just Repeater.

- Attempt to connect directly without a ticket — expect rejection.
- Obtain a valid ticket via `POST /api/v1/scans/{scan_id}/ws-ticket`, then attempt to use it against a **different** `scan_id`'s WebSocket — expect rejection (scan-scoping check).
- Obtain a ticket, use it once successfully, then attempt to reuse the exact same ticket string for a second connection — expect rejection (single-use).
- Race test (harder to do in Burp alone — a small script with two near-simultaneous connection attempts using the same ticket is more reliable): confirm only one of two near-simultaneous attempts succeeds.

## 6. Injection Surfaces

- Every list/filter endpoint (`GET /scans`, `/targets`, `/reports` with query params) — Burp's Intruder with a SQLi payload list against every query param. Expected: SQLAlchemy parameterization means these should be inert (return 422/empty results, never a SQL error or behavioral difference indicating injection). A 500 with a database-error envelope (`core/error_handlers.py::database_exception_handler`) on a malformed filter value would itself be worth flagging (information disclosure of a query shape, even without full injection) — confirm the generic `"A database error occurred."` message, no detail, is what's actually returned.
- Report generation (`POST /reports/{scan_id}/generate`) — no client-supplied fields flow into the PDF/JSON templates per `data_assembler.py`'s design (scan/finding data only) — confirm no request body field is reflected unescaped in the generated PDF (would be a Jinja2/WeasyPrint templating-injection concern if ever added later; not currently reachable per the reviewed code, worth a quick live confirmation since PDF generation code paths are exactly the kind of thing static review can miss a reflected field in).

## 7. Headers — Confirm Live, Not Just In Code

Use Burp's Proxy > HTTP history, check response headers on: a normal 200, a 401, a 404, and a 500 (trigger one deliberately, e.g. malformed JSON body) — confirm the full header set (`Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`) is present on **all four**, not just the happy path. This is the specific claim in `ThreatModel.md` §7 ("including error responses") that static review confirmed via code structure but should be spot-checked live.

## 8. Out of Scope for This Guide

- Frontend XSS/DOM testing — separate ownership area, needs its own guide against the React app specifically.
- Load/DoS testing against the scanner's own outbound modules — covered by unit-level timeout/cap tests already in the suite; a live DoS test against this app's *scanners* would itself require a target to scan, circling back to the same authorization concern noted at the top of §4.
