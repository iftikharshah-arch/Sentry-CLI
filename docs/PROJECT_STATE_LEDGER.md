# Project State Ledger — as of 2026-07-29

**Purpose:** a single, current status snapshot distributed to all contributors after each significant review, so work exchanged directly with Claude 4 (docs, patches, decisions) doesn't stay invisible to everyone else. This package will be reissued whenever there's meaningful change — check the date above against what you already have before assuming yours is current.

**What's included alongside this ledger:** `SCAN_MANAGER.md`, `API_CONTRACTS.md`, `ARCHITECTURE.md` — three docs that existed only in exchanges with Claude 4 until now. All three are real, reviewed, and have known caveats listed below. `REPORT_SPECIFICATION.md` (Claude 3's) is not included here since it was delivered as part of a normal zip and should already be in the shared tree.

---

## Per-contributor status

### Claude 1 (Scan Engine & Orchestration) — unavailable (out of messages)
**Done, verified:** pause/resume/stop/cancel, scheduled scans, queue management, graceful shutdown, ETA/elapsed-time calculation, the shutdown-vs-hard-stop cancellation fix, `created_by` added to scan schemas, `SCAN_MANAGER.md`/`API_CONTRACTS.md` (scan-lifecycle section) written.

**Left open when they went unavailable:**
- 🔴 `SCAN_MANAGER.md` §8 claims CVE correlation + risk scoring are individually error-isolated (won't cascade to `FAILED`). **Verified false** — no try/except exists around that call site in the code they sent. Needs either the actual fix or a doc correction. Sent to Claude 1, no response yet.
- Minor: `SCAN_MANAGER.md` §6 still says "13 modules," not updated for Claude 5's 3 additions (16 total). Low priority.

### Claude 2 (Authentication & Users) — active
**Done, verified:** full RBAC system (4 roles), `roles.py`/`dependencies.py`/`can_control_owned_resource`, refresh-token reuse detection, the severe pre-existing `session.commit()` bug (predates this whole project — found and fixed), `must_change_password` flow + migration, rate limiting.

**Not yet independently reviewed by Claude 4** (claimed done, not line-by-line verified): user management (`users.py`, `UserManagementPage.tsx`), audit logs, `SettingsPage.tsx` rewrite.

**Currently assigned, not yet delivered:**
- `main.py` reconciliation (Claude 1's lifespan hooks + Claude 2's router registrations — current file has neither, reads as the untouched original)
- `dashboard_repository.py`/`dashboard.py` scoping (all 7 methods, zero `owner_id` references currently)
- `reports.py` ownership check (currently none)

### Claude 3 (Dashboard & Reports) — active
**Done, verified:** dashboard KPI cards, dark mode fix, notifications, report viewer + CSV/HTML export (XSS-checked), scan comparison + `ComparisonSeverityChart`, filters, cosmetic RBAC gating, `router.tsx` reconciliation, `REPORT_SPECIFICATION.md`, `ARCHITECTURE.md` (§1/§5-7, §2-4 honestly left unresolved), `.env` hygiene report.

**Not yet addressed:** landing-page work is arguably done (LoginPage brand panel) but was never a dedicated separate page — worth confirming with the project owner if something further was intended.

### Claude 5 (Vulnerability Research → Scan Engine integration) — unavailable (out of messages)
**Done, verified:** 3 new scanner modules (open redirect, API security, email security), registry wiring, the `backend/app` vs `backend/backend/app` directory-divergence fix (Dockerfile relocation, `docker-compose.yml` context fix, `alembic.ini` path — all independently verified working), migration chain complete (`0001`→`0006`), RBAC wiring + tests on scan-control endpoints (`test_scans_rbac.py`).

**Left open when they went unavailable:**
- 🔴 `_check_cors` in `security_header_scanner.py` still bypasses `safe_get()` — no response-size cap, hardcoded timeout. Flagged twice, not yet fixed.
- `.env` files still present in deliveries (packaging issue, not a `.gitignore` issue — see Claude 3's report). Process fix needed on the zip-assembly side, not code.

---

## Cross-cutting open items, deliberately unassigned

These need domain expertise neither active contributor (2, 3) currently has. Queue for Claude 1 or 5's return rather than force-fitting:
- `DATABASE_SCHEMA.md`, `RISK_SCORING.md`, `CVE_CORRELATION.md` — still missing, cited throughout the codebase, nobody has written them.
- `_check_cors` fix (scanner internals — Claude 5's domain).

## Known Issues ledger (KI numbers referenced across docs)
- **KI-002, KI-003** — Claude 2's auth timing-leak and refresh-reuse fixes. Closed, verified.
- **KI-009** — the original data-scoping escalation (no role-based filtering on `/scans`, `/dashboard`, `/reports`). Partially closed: scan-level control endpoints done and tested; list/detail scoping, dashboard scoping, and reports scoping still open (see Claude 2's current assignment above).
- Severe unnumbered bug: `AuthService` never called `session.commit()` — predates this project, found and fixed by Claude 2.

## Process note
This ledger and the three included docs represent the most current state Claude 4 can verify. Contributors should treat their own last-received zip as potentially stale against this document, not the other way around. Going forward, this package will be reissued after review cycles with meaningful state changes — check the date header.
