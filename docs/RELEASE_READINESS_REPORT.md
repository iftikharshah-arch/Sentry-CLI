# Backend Release Readiness Report

**Prepared by:** Backend Security & Release Engineer
**Basis:** real execution against a real PostgreSQL 16 database, real HTTP requests, a real WebSocket handshake, and a real scan against a real target, wherever stated below — distinguished explicitly from code that was reviewed but could not be executed in this environment (see the QA discipline note at the end).
**Test results:** 276/276 passing (216 unit, 60 integration), confirmed stable across two consecutive full runs. Coverage: 84%.

---

## 1. Completed features

- **Authentication & Authorization** — login, refresh (with rotation and now compromise-signal detection on reuse), logout. Argon2id password hashing. JWT with explicit algorithm whitelisting. Every protected route confirmed individually to require authentication. Login timing side-channel closed. Role-based access control (`require_role`) implemented and tested, ready for a future multi-user phase though Phase 1 uses one role.
- **Target submission** — full SSRF/scope guard (private/loopback/link-local/cloud-metadata rejection, DNS-rebinding re-validation at connection time).
- **Scan orchestration** — all 12 scanner modules, sequential execution, per-module timeout/failure isolation, cancellation (verified to actually stop a running scan mid-flight, not just accept the request), live WebSocket progress via a purpose-built single-use ticket auth mechanism (not the REST bearer token — a stateless JWT can't be atomically consumed, which the ticket design requires).
- **CVE Correlation Engine** — Path A (CPE) → Path B (keyword) → Path C (CIRCL fallback), confidence scoring, version-range matching, write-through caching, process-wide-coordinated rate limiting (fixed a gap where concurrent scans could collectively exceed the real external rate limits). NVD field-parsing checked against real, current API documentation.
- **Risk Engine** — now permanently backend-owned (previously blocked on another team member's deliverable that never arrived). `scans.overall_risk_score` is computed for real and persisted for every scan — it was NULL for every scan ever run before this pass. Verified end-to-end against a real completed scan.
- **Report Engine** — both PDF and JSON, verified end-to-end including a real rendered PDF (correct content-type, real `%PDF-` magic bytes, non-trivial size) — this is now a permanent, automated regression guard for a feature that was completely broken until a dependency pin fix, and previously had zero test coverage.
- **Dashboard** — both endpoints verified field-for-field against `API_CONTRACTS.md`, and their aggregate computations verified against real seeded data (correct NULL-handling in averages, correct severity grouping, correct "most recently completed scan" logic).
- **Security response headers** — all 6 required headers (`Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`) implemented, documented, and verified present on both success and error responses. Previously blocked on an undelivered bug-tracker snippet; implemented directly as a standard, well-understood pattern.
- **Database** — 9 tables, 3 migrations, full round-trip verified from an empty database in both directions, zero schema drift between the models and the actual migration history (`alembic check` passes cleanly — this was not previously true; found and fixed during this pass).

## 2. Known limitations (documented, not hidden)

- **Single admin role only** — genuinely acceptable for Phase 1's stated scope; `require_role` exists and is tested for when this changes.
- **`REPORTS_STORAGE_DIR` defaults to `/tmp`** (non-durable) — must be overridden to a persistent volume in production; documented in three places (`.env.example`, `ThreatModel.md` §9, `DEPLOYMENT_GUIDE.md` §4).
- **WebSocket ticket store and CVE rate limiter are in-process, single-worker-process singletons** — correct and sufficient for Phase 1's single-process deployment (confirmed against `docker-compose.yml`: one backend service, no replica count); would need a shared backend (e.g. Redis) for multi-replica deployment. Named explicitly in `ThreatModel.md` §6 as a future item.
- **No pre-search CVE cache check** — the correlator writes every live match to the local cache but doesn't check it before searching; a documented Phase-1 scope decision (`CVE_CORRELATION.md` §8), not a bug.
- **CIRCL's exact response envelope shape has a residual, flagged uncertainty** — its underlying service migrated to different backend software, documented by its own maintainers as "mostly backwards compatible," not confirmed identical. Endpoint path itself confirmed current.
- **`nvd_client.py`/`circl_client.py` verified against real API documentation, not a live call from this specific sandbox** (its network policy blocks both hosts directly). A live smoke test from an environment with normal outbound access is recommended before first production traffic — see `DEPLOYMENT_GUIDE.md` §9.

## 3. Remaining bugs

**None currently open.** Every issue tracked in `KNOWN_ISSUES.md` (5 entries: a scanner reporting false success on failure, a login timing side-channel, a missing compromise-signal response to token-reuse, and two test-coverage gaps) has been reviewed, fixed where a real code change was warranted, and verified with a real executed test. Full detail and resolution notes are in `KNOWN_ISSUES.md` itself.

Two additional issues were found and fixed during this same pass, not from the known-issues list:
- `Settings`' default representation exposed `JWT_SECRET_KEY` and `DATABASE_URL` (which embeds the DB password) in full plaintext — confirmed directly, fixed with `SecretStr`.
- `DEBUG=true` and a wildcard `CORS_ALLOWED_ORIGINS` both had no production guard, despite `DEBUG=true` being `.env.example`'s own default — both now refuse to start in production, matching the existing `JWT_SECRET_KEY` guard's pattern.
- The base `docker-compose.yml` hardcoded Uvicorn's dev-only `--reload` flag and bind-mounted the source tree — live in any environment using the file as-is, including production. Fixed.
- The `Dockerfile` was missing WeasyPrint's actual runtime system dependencies — PDF generation would have crashed in the real deployed container the first time anyone requested one, despite working fine in every dev/test environment that happened to already have those libraries installed.
- `.env.example` had one stale, wrong value (`JWT_ACCESS_TOKEN_EXPIRE_MINUTES=30`, left over from before an earlier fix changed the real default to 15) and was missing 13 real settings entirely.
- A genuine resource leak in the test suite itself (an unclosed database engine in one integration test fixture) was found and fixed after it caused an intermittent teardown-time error under a full combined test run — confirmed stable across two consecutive full runs after the fix.

## 4. Deployment readiness

**Ready**, contingent on the environment-specific setup covered in `DEPLOYMENT_GUIDE.md`: TLS termination upstream (this application doesn't terminate TLS itself), the required environment variables (`JWT_SECRET_KEY`, `POSTGRES_PASSWORD`, `CORS_ALLOWED_ORIGINS`, `DEBUG=false`, all of which the application now actively refuses to boot without in production rather than silently accepting a weak configuration), and persistent storage for `REPORTS_STORAGE_DIR` if report durability across restarts matters for the deployment.

## 5. Accepted technical debt

- `orchestrator.py` sits at 71-74% test coverage — deeper error-recovery and cancellation-timing branches remain untested, though reviewed and each has a clear, deliberate comment explaining its behavior. Not release-blocking; the core orchestration path (a scan running to completion, and a scan being cancelled mid-flight) is verified end-to-end.
- `pdf_renderer.py` (84%) and `report_generation/service.py` (82%) have minor untested edge-case branches beyond the now-covered happy path.
- The Risk Engine's Volume Adjustment formula (`RISK_SCORING.md` §5) was reconstructed from `ADR-0017`'s summary rather than the literal spec document, which was not available to this engineer — the +0.5-per-finding increment and the ≥7.0-effective-score threshold for what counts are a documented, reasonable interpretation of the one genuinely unspecified detail, not a silent invention. If the original spec text specifies a different constant, that's a one-line change, not a rearchitecture.

## 6. Remaining manual tests (recommended before first production traffic)

1. **Live CVE API smoke test** (§2 above) — run one real scan from an environment with normal outbound internet access and confirm a real CVE correlation actually happens against live NVD/CIRCL data, not just the schema-verified client code.
2. **Docker build and compose-up** — this environment has no `docker` binary; every Docker-related change in this pass (`Dockerfile`, `docker-compose.yml`, `.dockerignore`) has been reviewed and reasoned through, but never actually built or run. Build the image and bring the stack up on a machine with Docker before trusting it fully.
3. **TLS/reverse-proxy integration** — confirm `Strict-Transport-Security` and the rest of the security headers behave as expected once real TLS termination is in front of the application, per `DEPLOYMENT_GUIDE.md` §6.
4. **Report storage durability** — confirm a persistent volume mount for `REPORTS_STORAGE_DIR` actually survives a container restart in your specific deployment platform.
5. **Frontend integration** — this report covers backend readiness only; the frontend (Claude C's scope) has its own integration surface (CORS origin match, WebSocket client behavior against the real ticket flow, etc.) not exercised here.

## 7. QA discipline note

Consistent with this engagement's explicit instruction not to assume execution where it wasn't possible: every claim above distinguishes **executed** (a real test was run and observed to pass, in this environment, against real PostgreSQL) from **reviewed** (checked by reading and reasoning about the actual source, but not run — primarily anything requiring the `docker` binary or a live call to `services.nvd.nist.gov`/`cve.circl.lu`, neither reachable from this sandbox). See `BACKEND_RELEASE_CHECKLIST.md` for this same distinction applied item-by-item.
