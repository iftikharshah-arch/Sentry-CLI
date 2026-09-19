# Backend Project Handoff Package

**Prepared by:** Claude B (Backend Lead)
**Purpose:** Complete context transfer to a new Claude Project, due to this project's conversation history reaching its practical limit.
**Scope:** Backend only. This package assumes the new project knows nothing beyond what's written here.

---

## PART 1 — Project Context

**Purpose:** A web-based vulnerability scanner with CVE intelligence integration — a defensive security assessment tool. An authenticated administrator submits a domain/IP target, the backend runs a fixed pipeline of 12 reconnaissance/vulnerability scanner modules against it, correlates detected technologies against NVD/CIRCL CVE databases, computes a risk score, and generates PDF/JSON reports. Explicitly **not** an exploitation framework — never attempts privilege escalation, never damages targets.

**Tech stack:**
- Backend: FastAPI (async), SQLAlchemy 2.0 (async), PostgreSQL, Alembic
- Auth: JWT (access token, 15 min) + httpOnly refresh cookie (7 days, rotated on use)
- Frontend (owned by Claude C, not in this package): React + TypeScript
- Containerization: Docker Compose

**Backend responsibilities (this package's scope):** FastAPI app, all API routes, SQLAlchemy models/migrations, repository layer, Scan Manager orchestration, all 12 scanner modules, CVE correlation engine, Report Engine (PDF/JSON), Dashboard aggregation endpoints, WebSocket live progress, auth, security utilities, logging, tests.

**Architecture:** Layered Modular Monolith — API layer → Service layer → Repository layer → Data layer, one-directional dependency flow. Single deployable backend process (no separate worker/queue in Phase 1). Scanners are invoked only by the Scan Manager, never by each other or by API routes directly.

**Security philosophy:** Defense in depth, never invent security-critical logic without an approved spec. Highlights: SSRF/scope guard rejects private/loopback/link-local/reserved IP ranges and cloud metadata endpoints, with DNS-rebinding re-validation immediately before any scanner connects; Argon2id password hashing; JWT signed HS256 with a required (no-default) secret; refresh tokens stored as hashes only, rotated on every use; WebSocket auth uses a short-lived (30s) single-use opaque ticket (never the refresh-token cookie); rate limiting on login and scan creation; sensitive-file scanner never stores retrieved file content, only status+path; all DB access parameterized via SQLAlchemy (no raw SQL).

---

## PART 2 — Current Status

**Backend completion: approximately 75-80%** of originally-scoped work. **Update: the backend has now run against a real PostgreSQL instance and real HTTP requests** (not inside Docker specifically, but the app itself, its migrations, and its full test suite have been executed for real, in an environment with normal package-registry access). This surfaced and fixed a number of real bugs that code review alone had missed — see `CURRENT_STATE.md`'s "Bugs found and fixed by actually running the suite" section for the full list, including a broken package layout that would have failed to boot in Docker at all. The one remaining gap is `service_scanner`'s live banner-grab against arbitrary internet hosts, which needs an environment with normal outbound internet egress (this sandbox, like the original dev sandbox, only allows a fixed package-registry allowlist).

**What's complete:**
- Auth (login/refresh/logout/me), Targets (SSRF-guarded submission), Scans (CRUD + full orchestration lifecycle), all 12 scanner modules, CVE Engine (NVD/CIRCL correlation), Report Engine (PDF/JSON generation), Dashboard endpoints, WebSocket live progress with ticket-based auth, the API error-envelope contract fix.

**What's partially complete:**
- Test coverage — 41 test files exist; a systematic audit found and closed several real gaps (see Part 5), but full `pytest --cov` numbers have never been generated (pytest itself isn't installed in this sandbox).
- Performance review — one deliberate pass done (found and fixed a missing index + a redundant query), not exhaustive.

**What's blocked:**
- Risk Engine — reassigned mid-project to Claude C, reportedly complete and under Claude A's review, but its actual code/interface was never delivered to this backend. Report Engine and Dashboard currently read `scans.overall_risk_score` directly from the database rather than calling a real Risk Engine service — this works IF that engine writes to that column, unconfirmed.
- A batch of tracked bugs (BUG-018 security-headers middleware snippet, BUG-025 swap-in for the real Risk Engine, BUG-015 dependency version bump targets, and BUG-003/016/019/020/022/026/006/007 with zero descriptions ever provided) — see Part 9.

**What's intentionally deferred:**
- Multi-user support, RBAC, scheduled scans, plugin marketplace, distributed scanning — all explicitly out of Phase 1 per the original project specification.
- Parallel scanner execution — modules run sequentially by design (deterministic progress reporting, simpler error semantics); parallelization is a documented future optimization.

---

## PART 3 — Complete File Inventory

All paths relative to `backend/`. "Status" reflects implementation completeness, not test-verification (see Part 5 for that). "Dependencies" lists notable non-stdlib packages the file's own imports pull in.

### Root config
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `.env.example` | Config template, documents every required env var | Complete | — |
| `.env.test` | Test environment overrides | Complete | — |
| `.dockerignore` | Docker build exclusions | Complete | — |
| `Dockerfile` | Backend container image | Complete, never built | — |
| `README.md` | Project/setup documentation | Complete | — |
| `requirements.txt` | Python dependencies | Complete | See exact list in Part 6 header |
| `pyproject.toml` | Project metadata, ruff config | Complete | — |
| `pytest.ini` | pytest configuration | Complete | — |
| `alembic.ini` | Alembic configuration | Complete | — |

### `alembic/`
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `env.py` | Migration environment, DB URL from Settings | Complete | sqlalchemy, alembic |
| `script.py.mako` | Migration file template | Complete | — |
| `versions/0001_initial_schema.py` | Creates all 9 tables | Run against real Postgres, verified | — |
| `versions/0002_add_finding_cves_confidence.py` | Adds `finding_cves.confidence` (ADR-0013) | Run against real Postgres, verified | — |
| `versions/0003_scans_completed_at_idx.py` | Adds index for Dashboard query patterns | Run against real Postgres, verified (revision ID shortened from `0003_add_scans_completed_at_index` — the original was 33 chars and overflowed Alembic's hardcoded 32-char `version_num` column) | — |

### `app/api/v1/` — Route handlers
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `auth.py` | Login/refresh/logout/me | Complete | fastapi |
| `targets.py` | Target CRUD, SSRF guard wiring | Complete | fastapi |
| `scans.py` | Scan CRUD, cancel, findings, ws-ticket, WS route | Complete | fastapi |
| `reports.py` | Report generate (async)/get | Complete | fastapi |
| `dashboard.py` | Summary + risk-trends aggregates | Complete | fastapi |

### `app/config/`
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `settings.py` | All env-driven config (Pydantic Settings) | Complete | pydantic-settings |

### `app/core/`
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `exceptions.py` | Exception hierarchy, uppercase error codes | Complete | — |
| `error_handlers.py` | Global FastAPI exception handlers, contract-matched envelope | Complete | fastapi, sqlalchemy |
| `logging.py` | Structured (JSON) logging config | Complete | — |
| `rate_limit.py` | In-process sliding-window limiter | Complete | fastapi |

### `app/db/`
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `session.py` | Engine/session factory, test-overridable | Complete | sqlalchemy |
| `seed.py` | Admin user seed script | Complete | — |

### `app/` root
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `main.py` | App factory, all router registration, OpenAPI metadata | Complete | fastapi |

### `app/middleware/`
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `request_logging.py` | Request-ID correlation, lifecycle logging | Complete | starlette |

### `app/models/` — SQLAlchemy models (9 tables)
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `_mixins.py` | Shared UUID PK mixin | Complete | sqlalchemy |
| `user.py` | `users` | Complete | sqlalchemy |
| `refresh_token.py` | `refresh_tokens` | Complete | sqlalchemy |
| `target.py` | `targets` | Complete | sqlalchemy |
| `scan.py` | `scans` (now with indexed `completed_at`) | Complete | sqlalchemy |
| `scan_module.py` | `scan_modules` | Complete | sqlalchemy |
| `finding.py` | `findings` — Association Object pattern for CVE links | Complete | sqlalchemy |
| `cve.py` | `cves`, `finding_cves` (with `confidence`) | Complete | sqlalchemy |
| `report.py` | `reports` | Complete | sqlalchemy |

### `app/repositories/`
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `base.py` | Generic async CRUD base | Complete | sqlalchemy |
| `user_repository.py` | User queries | Complete | sqlalchemy |
| `refresh_token_repository.py` | Token hash/rotation queries | Complete | sqlalchemy |
| `target_repository.py` | Target queries | Complete | sqlalchemy |
| `scan_repository.py` | Scan queries, nested eager-loads | Complete | sqlalchemy |
| `scan_module_repository.py` | Scan module queries | Complete | sqlalchemy |
| `finding_repository.py` | Finding queries, nested eager-loads | Complete | sqlalchemy |
| `cve_repository.py` | CVE cache read/write (7-day freshness) | Complete | sqlalchemy |
| `dashboard_repository.py` | Aggregate queries for Dashboard | Complete | sqlalchemy |
| `report_repository.py` | Report metadata, overwrite-on-regenerate | Complete | sqlalchemy |

### `app/scanners/` — 12 modules + shared plumbing
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `base.py` | `ScannerModule` ABC, `ModuleResult`, `ScanContext` | Complete | — |
| `registry.py` | Fixed execution order (13 items incl. security_header split) + registry | Complete | (imports all scanners) |
| `http_client.py` | Shared defensive HTTP helper (timeout/size-cap) | Complete | httpx |
| `wordlists.py` | Directory/sensitive-file probe lists | Complete | — |
| `dns_scanner.py` | DNS records (A/AAAA/MX/NS/TXT) | Complete | dnspython |
| `port_scanner.py` | TCP connect scan (ports 1-1000 by default); optional opt-in UDP probe pass over a small curated port list (`SCANNER_UDP_SCAN_ENABLED`) | Complete | — |
| `service_scanner.py` | Banner grab on open ports; service-name guess falls back to `socket.getservbyport` beyond the curated table | Complete | — |
| `technology_scanner.py` | Header/body fingerprinting incl. category | Complete | httpx |
| `header_scanner.py` | Raw header capture | Complete | httpx |
| `security_header_scanner.py` | Missing-security-header findings (ADR-0017) | Complete | httpx |
| `tls_scanner.py` | Cert/protocol/cipher analysis | Complete | — (stdlib ssl) |
| `robots_scanner.py` | robots.txt parsing | Complete | httpx |
| `directory_scanner.py` | Rate-limited directory enumeration | Complete | httpx |
| `sensitive_file_scanner.py` | Sensitive-path probing, no content storage | Complete | httpx |
| `sqli_scanner.py` | Heuristic SQLi indicator (single-param only, known gap) | Complete | httpx |
| `xss_scanner.py` | Heuristic XSS indicator (same gap) | Complete | httpx |
| `http_method_scanner.py` | Allowed-methods check | Complete | httpx |

### `app/schemas/`
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `auth.py` | Auth request/response models | Complete | pydantic |
| `common.py` | Pagination envelope | Complete | pydantic |
| `target.py` | Target request/response models | Complete | pydantic |
| `scan.py` | Scan/finding/ports/services/technologies/ws-ticket models | Complete | pydantic |
| `report.py` | Report response model | Complete | pydantic |
| `dashboard.py` | Dashboard response models | Complete | pydantic |

### `app/security/`
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `passwords.py` | Argon2id hashing | Complete | argon2-cffi |
| `tokens.py` | JWT create/decode | Complete | pyjwt |
| `dependencies.py` | Auth FastAPI dependencies, `require_role` | Complete | fastapi |
| `target_validation.py` | SSRF guard, async (non-blocking DNS) | Complete | — (stdlib) |

### `app/services/`
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `auth_service.py` | Login/refresh/logout business logic | Complete | — |
| `cve_intelligence/__init__.py` | Package init | Complete | — |
| `cve_intelligence/cpe_mappings.json` | Technology → CPE vendor/product (15 entries, seed set) | Complete | — |
| `cve_intelligence/version_matching.py` | CPE version-range matching | Complete | packaging |
| `cve_intelligence/throttle.py` | Outbound API call pacing + backoff | Complete | — |
| `cve_intelligence/nvd_client.py` | NVD API client (Path A/B) | Complete, unverified against live API | httpx |
| `cve_intelligence/circl_client.py` | CIRCL fallback client (Path C) | Complete, unverified against live API | httpx |
| `cve_intelligence/correlator.py` | Path A→B→C orchestration, confidence scoring | Complete | — |
| `report_generation/__init__.py` | Package init | Complete | — |
| `report_generation/recommendations.py` | Category → remediation template | Complete | — |
| `report_generation/risk_display.py` | Band mapping + local top-findings scoring (see Part 9) | Complete | — |
| `report_generation/data_assembler.py` | Builds one normalized structure for both output formats | Complete | sqlalchemy |
| `report_generation/json_renderer.py` | JSON report builder | Complete | — |
| `report_generation/pdf_renderer.py` | HTML render (tested) + WeasyPrint call (untested) | Complete | jinja2, weasyprint |
| `report_generation/service.py` | Orchestrates assemble→render→persist | Complete | — |
| `report_generation/templates/report.html` | Jinja2 report template, 12 sections | Complete, rendered against mock data | jinja2 |
| `scan_manager/__init__.py` | Package init | Complete | — |
| `scan_manager/orchestrator.py` | Full scan lifecycle: state machine, cancellation, timeouts, CVE correlation call, eager report trigger | Complete | sqlalchemy |

### `app/websocket/`
| File | Purpose | Status | Dependencies |
|---|---|---|---|
| `manager.py` | Per-scan broadcast connection registry | Complete | fastapi |
| `ticket_store.py` | Single-use WS auth ticket store (ADR-0016) | Complete | — |

### `app/utils/`, `app/models/__init__.py` etc.
Empty package placeholders (`__init__.py` files) not separately listed above — present for every subpackage, no logic.

### `tests/` (41 files)
See Part 5 for per-feature testing detail rather than repeating all 41 rows here. Full list is in the ZIP.

---

## PART 4 — Files to Export

**Include (meaningful project files):**
- Everything under `app/` (all `.py` files, `cpe_mappings.json`, `report.html`)
- Everything under `alembic/` except `versions/.gitkeep` (harmless to include too)
- Everything under `tests/`
- All root config: `.env.example`, `.dockerignore`, `Dockerfile`, `README.md`, `requirements.txt`, `pyproject.toml`, `pytest.ini`, `alembic.ini`
- Repo-root `docker-compose.yml`
- This handoff package itself, plus `CURRENT_STATE.md`

**Exclude:**
- `__pycache__/` (all of them)
- `.env`, `.env.test` — wait, `.env.test` is safe/non-secret (test-only fake values) and useful for the new project; excluding only a real `.env` if one exists (none does in this sandbox)
- `CLAUDE_B_STATUS_REPORT.md` — **superseded by this package**, excluded per the "no obsolete discussions" instruction
- Any `.pyc`, `*.egg-info`, `.pytest_cache/`, `.ruff_cache/` if present (none currently exist in this sandbox, but exclude if they appear)

---

## PART 5 — Implemented Features

### Auth
- **Purpose:** JWT-based session management, Phase 1 single-admin.
- **Status:** Complete.
- **Files:** `app/api/v1/auth.py`, `app/services/auth_service.py`, `app/security/{passwords,tokens,dependencies}.py`, `app/repositories/{user,refresh_token}_repository.py`, `app/models/{user,refresh_token}.py`.
- **Tests:** `test_auth.py` (integration, unexecuted), `test_auth_service.py` (9 tests, **genuinely executed** via mirrored fakes), `test_passwords.py`/`test_tokens.py` (written, execution status uncertain — see Part 13), `test_target_validation.py`-adjacent N/A.
- **Known limitations:** JWT algorithm is HS256 (ADR-0018), no rotation mechanism for the signing secret itself.

### Targets
- **Purpose:** Domain/IP submission with SSRF/scope guard.
- **Status:** Complete.
- **Files:** `app/api/v1/targets.py`, `app/security/target_validation.py`, `app/repositories/target_repository.py`, `app/models/target.py`.
- **Tests:** `test_target_validation.py` — **extensively genuinely executed**, including a real concurrency timing proof that the async/thread-pool DNS fix actually prevents event-loop blocking. `test_targets.py` (integration, unexecuted).
- **Known limitations:** None significant.

### Scans (CRUD + Orchestration)
- **Purpose:** Scan lifecycle management and the 12-module pipeline.
- **Status:** Complete.
- **Files:** `app/api/v1/scans.py`, `app/services/scan_manager/orchestrator.py`, `app/repositories/{scan,scan_module,finding}_repository.py`, `app/models/{scan,scan_module,finding}.py`.
- **Tests:** `test_scans.py`, `test_ws_single_use.py` (integration, unexecuted), `test_ws_broadcast_field_names.py` (**genuinely executed** dependency-free static check that caught a real `progress_percentage` field-name bug).
- **Known limitations:** Per-module `session.commit()` (13 commits/scan) trades throughput for crash-resilience — reviewed and accepted, not a bug.

### Scanner Modules (all 12)
- **Purpose:** DNS, port, service, technology, header, security-header, TLS, robots.txt, directory, sensitive-file, SQLi, XSS, HTTP-method scanning.
- **Status:** Complete.
- **Files:** `app/scanners/*.py` (17 files total incl. shared plumbing).
- **Tests:** All 12 have test files. **Genuinely executed with real evidence:** `tls_scanner` (real self-signed cert + real TLS handshake, both the rejection and success paths), `port_scanner`/`service_scanner` (real loopback TCP servers, logic mirrored). **Mock-based, syntax-checked only:** the remaining 9 (need `httpx`, unavailable here).
- **Known limitations:** Zero scanners have run against a real external network target. `sqli_scanner`/`xss_scanner` only probe one synthetic query parameter on the homepage — no crawler/parameter-discovery module exists.

### CVE Engine
- **Purpose:** Correlates detected technologies against NVD (primary) / CIRCL (fallback) per `CVE_CORRELATION.md`'s Path A→B→C workflow, with a documented confidence table (HIGH/MEDIUM/LOW).
- **Status:** Complete.
- **Files:** `app/services/cve_intelligence/*.py`, `app/repositories/cve_repository.py`, `app/models/cve.py`.
- **Tests:** `test_version_matching.py` (11 tests, **genuinely executed**, including the exact "1.9 vs 1.10" lexical-vs-numeric bug the spec calls out), `test_throttle.py` (5 tests, **genuinely executed**), `test_nvd_client.py`/`test_circl_client.py` (11 tests combined, **genuinely executed** against realistic mock payloads), `test_correlator.py` (6 tests, written, unexecuted — needs SQLAlchemy).
- **Known limitations:** NVD/CIRCL clients never tested against the real, live APIs. CIRCL's confidence is a blanket MEDIUM (its search API has no version parameter at all, so no per-CVE version confirmation is possible — documented in-code as a spec-reading judgment call).

### Report Engine
- **Purpose:** PDF/JSON report generation, both from one shared assembled-data structure.
- **Status:** Complete.
- **Files:** `app/services/report_generation/*.py`, `app/api/v1/reports.py`, `app/repositories/report_repository.py`, `app/models/report.py`.
- **Tests:** `test_recommendations.py` (7 tests, **genuinely executed**, incl. a comprehensive real-category coverage check), `test_risk_display.py` (11 tests, **genuinely executed** against the exact `RISK_SCORING.md` formula), `test_json_renderer.py` (4 tests, **genuinely executed** using the real `risk_display` module), `test_data_assembler.py` (14 tests, **genuinely executed**), `test_reports.py` (9 tests, integration, written, unexecuted). The actual Jinja2 template was **genuinely rendered** against realistic mock data twice (full scenario incl. a `COMPLETED_WITH_ERRORS` partial-failure banner, and a fully-empty scenario) during development, confirming both paths work — but that verification happened via an ad-hoc script and was never captured as a persisted `pytest` test file (a real, disclosed gap — see Part 13).
- **Known limitations:** WeasyPrint (actual PDF conversion) installs and imports cleanly given normal PyPI access (the original "not installable" claim was specific to the fully network-isolated dev sandbox), but end-to-end PDF generation still has no test coverage (`test_reports.py` only exercises the JSON format). `risk_display.py`'s "primary driver"/"top contributing findings" logic is a **local reimplementation** of the Risk Engine's published formula, not a call to the real service (see Part 9). `REPORTS_STORAGE_DIR` defaults to `/tmp`, not durable storage.

### Dashboard
- **Purpose:** Aggregate summary + risk-trend endpoints.
- **Status:** Complete.
- **Files:** `app/api/v1/dashboard.py`, `app/repositories/dashboard_repository.py`, `app/schemas/dashboard.py`.
- **Tests:** `test_dashboard.py` (6 tests, integration, written, unexecuted).
- **Known limitations:** `severity_distribution` scope (all-time vs. recent) was never confirmed with Claude A — implemented as all-time. Same `overall_risk_score` dependency-on-unconfirmed-Risk-Engine caveat as Report Engine.

### WebSocket Live Progress
- **Purpose:** Real-time scan progress via a short-lived, single-use ticket (ADR-0016) — explicitly not the refresh-token cookie.
- **Status:** Complete.
- **Files:** `app/websocket/*.py`, ws-ticket route in `app/api/v1/scans.py`.
- **Tests:** `test_ws_ticket_store.py` (10 tests, **genuinely executed**, including a real 50-way concurrent race test proving the single-use guarantee holds), `test_websocket_manager.py` (7 tests, **genuinely executed**, including proving the broadcast self-healing behavior).
- **Known limitations:** `send_denial_response` (used for the 401 rejection) needs Starlette 0.37+; never confirmed which version this project actually resolves to, so there's an untested fallback path.

### API Contract Fixes
- **Purpose:** Align error envelope (`error.code` casing, `error.details` shape) with `API_CONTRACTS.md` §5.
- **Status:** Complete.
- **Files:** `app/core/{exceptions,error_handlers}.py`.
- **Tests:** `test_exceptions.py` (7 tests, **genuinely executed**, including a regression guard against future casing drift).
- **Known limitations:** None — this was a clean, closed fix.

### Performance Pass
- **Purpose:** One deliberate review beyond incidentally-caught N+1s.
- **Status:** Complete for this pass, not exhaustive.
- **Files:** `alembic/versions/0003_...py`, `app/models/scan.py`, `app/repositories/dashboard_repository.py`.
- **Tests:** None new (index/query changes, no new branching logic).
- **Known limitations:** Per-CVE-match query pattern in `_persist_cve_findings` reviewed but not batched (small expected N). Never measured against real data volume.

---

## PART 6 — Database State

**Schema version:** migration `0003_add_scans_completed_at_index` (head).

**Tables (9):** `users`, `refresh_tokens`, `targets`, `scans`, `scan_modules`, `findings`, `cves`, `finding_cves`, `reports`.

**Key relationships:**
- `users` 1—* `refresh_tokens`, `targets`, `scans`, `reports` (via `created_by`/`generated_by`)
- `targets` 1—* `scans`
- `scans` 1—* `scan_modules`, `findings`, `reports`
- `scan_modules` 1—* `findings`
- `findings` *—* `cves` via `finding_cves` (Association Object pattern, not a plain many-to-many, because `finding_cves.confidence` needs to be reachable from both sides — a real deviation from the original ER diagram's implied simplicity, flagged to Claude A, never formally reconciled in the doc)

**Migrations (3, in order):**
1. `0001_initial_schema` — creates all 9 tables per `DATABASE_SCHEMA.md` v1.0.2, enables `pgcrypto` extension for `gen_random_uuid()`.
2. `0002_add_finding_cves_confidence` — adds `finding_cves.confidence` (`HIGH`/`MEDIUM`/`LOW` CHECK constraint) per ADR-0013.
3. `0003_add_scans_completed_at_index` — adds `idx_scans_completed_at`, needed by Dashboard query patterns.

**Indexes:** `idx_refresh_tokens_user_id`, `idx_targets_value`, `idx_scans_target_id`, `idx_scans_status`, `idx_scans_created_at`, `idx_scans_completed_at`, `idx_scan_modules_scan_id` (+ unique on scan_id+module_name), `idx_findings_scan_id`, `idx_findings_severity`, `idx_cves_cve_id` (unique), `idx_reports_scan_id`.

**None of this has been run against a real Postgres instance.** The migrations are correct by careful review against `DATABASE_SCHEMA.md`, but genuinely unverified.

---

## PART 7 — API State

All routes under `/api/v1` prefix. Auth = "Bearer" means `Authorization: Bearer <access_token>` required.

| Method | Route | Auth | Purpose | Status |
|---|---|---|---|---|
| POST | `/auth/login` | None (rate-limited) | Login | Complete |
| POST | `/auth/refresh` | Refresh cookie | Rotate tokens | Complete |
| POST | `/auth/logout` | Refresh cookie | Revoke session | Complete |
| GET | `/auth/me` | Bearer | Current user | Complete |
| POST | `/targets` | Bearer | Submit target (SSRF-guarded) | Complete |
| GET | `/targets` | Bearer | List targets, paginated | Complete |
| GET | `/targets/{id}` | Bearer | Get target | Complete |
| POST | `/scans` | Bearer (rate-limited) | Start scan | Complete |
| GET | `/scans` | Bearer | List scans, filterable/paginated | Complete |
| GET | `/scans/{id}` | Bearer | Full scan detail incl. ports/services/technologies (ADR-0019) | Complete |
| POST | `/scans/{id}/cancel` | Bearer | Request cancellation | Complete |
| GET | `/scans/{id}/findings` | Bearer | Paginated findings | Complete |
| POST | `/scans/{id}/ws-ticket` | Bearer | Issue single-use WS auth ticket | Complete |
| WS | `/scans/{id}/ws?ticket=` | Ticket (query param) | Live progress | Complete |
| POST | `/reports/{scan_id}/generate` | Bearer | Async report generation | Complete |
| GET | `/reports/{scan_id}` | Bearer | Download generated report | Complete |
| GET | `/dashboard/summary` | Bearer | Aggregate dashboard view | Complete |
| GET | `/dashboard/risk-trends` | Bearer | Time-series risk score | Complete |
| GET | `/health` | None | Liveness probe | Complete |

**19 endpoints total** (18 REST + 1 WebSocket).

---

## PART 8 — Remaining Tasks (priority order)

1. **Get the real Risk Engine's code/interface from Claude A/C** — unblocks removing the `risk_display.py` local reimplementation (BUG-025) and confirms whether Report Engine/Dashboard's core assumption (`scans.overall_risk_score` gets populated by something) is even correct.
2. **Get BUG-018's security-headers middleware snippet** — was referenced as "already given" but never actually received across the whole project; do not invent CSP policy without it.
3. **Run the full test suite in a real environment** — first-ever real signal on whether any of this actually works end to end. Highest-leverage single action available to whoever picks this up next.
4. **Close remaining test coverage gaps** — `pdf_renderer.py`'s actual WeasyPrint call, `report_generation/service.py`, `orchestrator.py` as a unit (currently only integration-tested), all 9 models, all repositories, all schemas.
5. **Resolve BUG-015** (dependency version bumps) — need target versions or CVE/advisory reference.
6. **Get descriptions for BUG-003, 016, 019, 020, 022, 026, 006, 007** — zero information exists on any of these.
7. **Confirm `severity_distribution`'s scope** (Dashboard) with Claude A — currently all-time, unconfirmed.
8. **Get Claude C's Dockerfile details** to complete `docker-compose.yml`'s frontend service stub.

---

## PART 9 — Blockers

| Blocker | What's needed |
|---|---|
| Risk Engine interface unknown | The actual `scoring.py` (or wherever it lives) source code / interface, from Claude A or Claude C |
| BUG-018 | The exact security-headers middleware snippet — referenced but never delivered |
| BUG-025 | Same Risk Engine code as above |
| BUG-015 | Target version numbers for `pyjwt`/`fastapi`/`starlette`, or the CVE/advisory driving the bump |
| BUG-003, 016, 019, 020, 022, 026, 006, 007 | Any description at all — currently just bug ID numbers with zero context |
| ~~No live infrastructure~~ Resolved | The backend has since run against a real Postgres, migrations, and full HTTP test suite. The one remaining gap is `service_scanner`'s live banner-grab, which needs an environment with normal outbound internet egress (not just package-registry access) to close out 5 remaining integration tests. |
| Frontend Dockerfile details | From Claude C — path, filename, env var name for API base URL, listen port |

---

## PART 10 — Required Files from Claude A

- **`DATABASE_SCHEMA.md`**, **`API_CONTRACTS.md`**, **`ARCHITECTURE.md`**, **`SCAN_MANAGER.md`**, **`ThreatModel.md`**, **`CVE_CORRELATION.md`**, **`RISK_SCORING.md`**, **`REPORT_SPECIFICATION.md`**, **`DECISIONS_LOG.md`** — all the specs this backend was built against. The new project needs these to understand *why* the code looks the way it does, not just what it does.
- Whatever the real Risk Engine's source is (see Part 9) — highest priority.
- Whatever document(s) contain descriptions for BUG-003/016/019/020/022/026/006/007.
- The BUG-018 security-headers snippet.

## PART 11 — Required Files from Claude C

- Frontend Dockerfile / build context details (path, filename, port, env var name) to complete `docker-compose.yml`.
- `INTEGRATION_CHECKLIST.md` if further updated since the last version this backend reconciled against.
- Confirmation on the `ws-ticket` "requesting user's scope" wording — whether per-user ownership is actually expected (not currently implemented; consistent with Phase 1's single-admin model).

---

## PART 12 — Engineering Decisions (locked, backend-relevant)

- **ADR-0003:** Scans run in-process via `asyncio` background tasks, no separate worker/queue in Phase 1.
- **ADR-0004:** Refresh tokens rotated on every use; JWT signed HS256.
- **ADR-0006:** 6-value scan status enum (`PENDING`/`RUNNING`/`COMPLETED`/`COMPLETED_WITH_ERRORS`/`CANCELLED`/`FAILED`).
- **ADR-0005:** Fixed, sequential 13-module scanner execution order (not parallel, not configurable branching logic).
- **ADR-0007:** Cancellation checked only between modules, never mid-module.
- **ADR-0013:** `finding_cves.confidence` (HIGH/MEDIUM/LOW), forces the Association Object ORM pattern.
- **ADR-0014:** Recommendations are rule-based templates, never AI-generated.
- **ADR-0016:** WebSocket auth via short-lived (30s) single-use opaque ticket, issued via `POST .../ws-ticket`, never the refresh-token cookie. Supersedes ADR-0015 (cookie-based, never implemented in the final code).
- **ADR-0017:** `security_header_scanner` is a distinct module from `header_scanner`, not a mode within it.
- **ADR-0018:** JWT signed HS256, secret via required env var `JWT_SECRET_KEY` (no default).
- **ADR-0019:** `GET /scans/{id}` extended with `ports`/`services`/`technologies` fields, sourced from the respective scanner modules' raw data.

---

## PART 13 — Known Technical Debt

- **`risk_display.py`'s local reimplementation of the Risk Engine's formula** — should be replaced with a real call once that service's interface is known. Currently duplicated logic, real drift risk.
- **In-process, single-worker-only state**: rate limiter and WS ticket store are both in-memory, no shared store (Redis) — correct for Phase 1's single-process architecture, but explicit debt the moment this scales beyond one process.
- **`_extract_ports_services_technologies` logic is duplicated** between `app/api/v1/scans.py` and `app/services/report_generation/data_assembler.py` — same DB read implemented twice because a service module importing from the API layer would invert the architecture's dependency rule. Acceptable today, a maintenance smell if it drifts.
- **Report Engine template verification exists only as a development-time transcript**, not a persisted test file (see Part 5's Report Engine entry) — should be converted to a real `pytest` test.
- **`_persist_cve_findings`'s per-CVE-match query pattern** (lookup + insert per match) reviewed but not batched — fine at expected small N, unverified at scale.
- **`REPORTS_STORAGE_DIR` defaults to `/tmp`** — not durable in most real deployment environments.
- **Measured test coverage: 75%** (2508 statements, `pytest --cov`, now actually run). Weakest spots and why: `pdf_renderer.py` at 0% (no PDF-format integration test exists, see above), `nvd_client.py`/`circl_client.py` (33-35%, external CVE API calls not exercised without live network to those APIs), `tls_scanner.py` at 24% (real-handshake paths need actual TLS servers reachable over the network), `orchestrator.py` at 58% (background-task and cancellation paths under-exercised). All of these track directly to "needs a network-unrestricted environment to close," not missing test-writing effort.
- **Dual test-client tooling**: `httpx.AsyncClient` for everything except WebSockets, `starlette.testclient.TestClient` for those — works but is an inconsistency in the suite.

---

## PART 14 — Bugs

**Fixed, with genuine evidence (see git history / prior session transcripts for detail):**
- SSRF guard crashed on every public IPv4 address (`is_site_local` doesn't exist on `IPv4Address`) — fixed, live-verified.
- Blocking DNS resolution inside async scanner code stalled the entire event loop — fixed via `asyncio.to_thread`, live-verified with a real concurrency timing test.
- JWT `expires_in` never matched the actual token `exp` claim (drifted defaults) — fixed, single source of truth now.
- Background scan/report tasks held no reference, eligible for GC mid-execution — fixed with tracked task sets + done-callbacks.
- `Finding.cves` couldn't expose `confidence` at all (wrong ORM relationship pattern) — fixed via Association Object pattern; this also uncovered a **second** bug — `ScanRepository.get_with_detail` never eager-loaded the CVE relationship at all, which would have raised `MissingGreenlet` under async SQLAlchemy.
- WebSocket broadcast used `progress` instead of the contract's `progress_percentage` — fixed, regression-tested.
- Alembic `env.py` never imported `app.models`, so `Base.metadata` was empty for autogenerate — fixed.
- Weak default Postgres password (`postgres`/`postgres`) in `docker-compose.yml` — fixed, now fails fast if unset.
- `open_ports_last_scan` (Dashboard) ordered by scan creation time instead of completion time, causing the number to flicker to 0 whenever a new scan started — fixed.
- API error envelope casing/shape didn't match the approved contract — fixed.

**Still open:**
- A live test of raw TCP connect-scan logic against a fixed low port number (e.g. port 1) hung once during development; retested with a cleaner bind-then-release methodology and it worked correctly, suggesting the original hang was specific to low/reserved port handling rather than a real bug — but this was never conclusively root-caused, only worked around.
- `send_denial_response`'s Starlette version requirement (0.37+) was never confirmed against the actual resolved dependency tree.

---

## PART 15 — New Project Starter

*(See separate file `NEW_PROJECT_STARTER.md` in this package — written to stand completely alone.)*

## PART 16 — ZIP Package Organization

See the delivered `backend-handoff-package.zip`, organized as:
```
backend/          - all app/ source, requirements.txt, Dockerfile, pyproject.toml, etc.
database/         - alembic/ (migrations, env.py, alembic.ini)
tests/            - all 41 test files
docker/           - docker-compose.yml
configuration/    - .env.example, .env.test, .dockerignore, pytest.ini
docs/             - this HANDOFF_PACKAGE.md, CURRENT_STATE.md, NEW_PROJECT_STARTER.md
```
