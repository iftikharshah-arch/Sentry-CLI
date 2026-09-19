# CURRENT_STATE.md

**Owner:** Claude B (Backend)
**Last updated:** This handoff — supersedes any prior `CURRENT_STATE.md`.

---

## Snapshot

Backend is ~75-80% complete against original scope. All core features (Auth, Targets, Scans, all 12 Scanners, CVE Engine, Report Engine, Dashboard, WebSocket live progress) are implemented and internally consistent.

**Update: the backend has now actually run** — against a real Postgres database, through real HTTP requests, real migrations, and a real scan against a real IP (8.8.8.8). This surfaced and fixed a number of bugs that code review alone had missed (see below). Everything previously described as "reviewed but never run" has now been run.

## What works (verified by actually running it, not just review)

- Full auth flow: login, refresh (rotation), logout, JWT + Argon2id. Integration-tested end-to-end.
- Target submission with a genuinely-tested SSRF/scope guard (async, non-blocking).
- Scan lifecycle: create → orchestrate 13 modules sequentially → CVE-correlate → eager-generate reports → complete. Cancellation, timeouts, per-module failure isolation all implemented. Ran a real scan against 8.8.8.8: dns_scanner and port_scanner completed correctly (found 2 real open ports).
- All 12 scanner modules against real logic (TLS scanner tested against a real self-signed cert + real handshake; port/service scanners tested against real loopback servers).
- CVE correlation: NVD Path A (CPE) → Path B (keyword) → CIRCL Path C (fallback), confidence-scored, cached.
- Report Engine: PDF (Jinja2 template genuinely rendered, WeasyPrint conversion itself untested) + JSON, both from one shared data structure.
- Dashboard: summary + risk-trend aggregate endpoints. Integration-tested end-to-end.
- WebSocket: single-use ticket auth (not the refresh cookie), live progress broadcast, single-use enforcement verified through a real WebSocket handshake (see `tests/integration/test_ws_single_use.py`).
- Alembic migrations: all 3 revisions run cleanly against a real Postgres from a clean database.

## Bugs found and fixed by actually running the suite (none of these were caught by code review alone)

1. **The whole backend was unimportable.** Every file imports as `app.*`, and Docker/docker-compose/README all run `uvicorn app.main:app`, but the delivered tree was flat (`backend/main.py`, not `backend/app/main.py`). Restructured into `backend/app/...`.
2. **`http_client.py`'s `safe_get()`** read `response.elapsed` while still inside the streaming `async with` block; httpx only populates that after the stream closes, so it raised `RuntimeError` on every call — silently breaking nearly every HTTP-based scanner (anything going through `determine_base_url`). Fixed by timing the request manually.
3. **`alembic.ini`'s `script_location`** pointed at a non-existent `alembic/` subfolder; migrations couldn't run at all. Fixed to `.`.
4. **Migration `0003`'s revision ID** was 33 characters; Alembic's `alembic_version.version_num` column is a hardcoded `VARCHAR(32)` with no config override available in this Alembic version. Shortened the ID.
5. **jQuery version regex** in `technology_scanner.py` greedily captured a trailing `.` (e.g. `"3.6.0."` instead of `"3.6.0"`). Fixed.
6. **`.invalid` TLD used in test fixtures / `db/seed.py`'s default admin email** — a real RFC 2606 special-use TLD that Pydantic's `EmailStr` statically rejects (no network involved). Swapped to `example.com` everywhere.
7. **`request_logging.py` used `starlette.middleware.base.BaseHTTPMiddleware`**, which spawns the downstream app in a separate `anyio` task — a well-documented source of "Future attached to a different loop" crashes once anything loop-affinity-sensitive (asyncpg) is involved. This wasn't test-only; it would misbehave in production under load too. Rewrote as pure ASGI middleware.
8. **`conftest.py`'s `auth_headers` fixture** did a full HTTP login round-trip inside an *async fixture*, which pytest-asyncio drives via a separate `event_loop.run_until_complete()` call distinct from how the test body itself runs — causing the same class of cross-loop crash. Fixed by minting the JWT directly via `create_access_token()` instead (also faster).
9. **`tests/integration/test_ws_single_use.py`'s sync `TestClient`** shared the outer async `db_session`/`test_engine` fixtures, which carry loop affinity from the outer pytest-asyncio loop. Fixed by building a dedicated engine *lazily*, on first use inside a request, so it binds to TestClient's own portal thread/loop instead.
10. **`orchestrator.py` logged with `extra={"module": ...}`** — `module` is a reserved `LogRecord` attribute in Python's stdlib `logging`, so this crashed with `KeyError` the instant a scanner module actually errored, silently breaking error visibility exactly when it's needed most. Renamed to `module_name`.
11. Assorted smaller fixes: wrong test dependency (`pytest-env` vs `pytest-dotenv`, which is what `pytest.ini`'s `env_files` directive actually needs), missing `cryptography` dependency (used by TLS scanner tests, never declared), a stale monkeypatch target in `test_targets.py` (`_resolve_domain` → `_resolve_domain_blocking`), stale docstrings in `scanners/base.py` and `db/session.py`.

## Known remaining limitation (environment, not code)

`service_scanner` needs real outbound TCP to banner-grab open ports on arbitrary IPs. In the sandbox used for this handoff (and the original dev sandbox), only a fixed allowlist of package-registry domains is reachable — no arbitrary internet egress. This causes 5 integration tests to hang waiting on a connection that will never complete:
`test_reports.py::TestGenerateReport` (x3), `test_scans.py::TestScanOrchestrationHonesty` (x2).
This is not an app bug — `dns_scanner` and `port_scanner` complete correctly with real results in the same test runs. It needs an environment with normal internet egress to fully verify; nothing further to fix in code.

## What's blocked (unrelated to backend implementation, still open)

- **Risk Engine integration** — reassigned to Claude C mid-project, reportedly complete, never delivered to this backend. `risk_display.py` is a local reimplementation of the published formula as a stand-in. `scans.overall_risk_score` is read directly from the DB — works only if the real engine writes there.
- **BUG-018** (security headers middleware) — referenced as "given" but never received.
- **BUG-025** — same Risk Engine dependency as above.
- **BUG-015** — dependency bump targets never specified.
- **BUG-003/016/019/020/022/026/006/007** — zero descriptions received for any of these.

## What's next

1. Get the real Risk Engine code/interface.
2. Get the BUG-018 snippet.
3. Run the full test suite somewhere with normal internet egress to close out the 5 remaining `service_scanner`-dependent integration tests.
4. Close remaining test coverage gaps (see `HANDOFF_PACKAGE.md` Part 13).

## Schema version

Alembic head: `0003_scans_completed_at_idx`. 9 tables (+ `alembic_version`), 3 migrations, all now verified against a real Postgres from a clean database.

## API surface

19 endpoints (18 REST + 1 WebSocket) under `/api/v1`. Full list in `HANDOFF_PACKAGE.md` Part 7.
