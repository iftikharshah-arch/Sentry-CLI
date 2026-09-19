# Backend Release Checklist

**Purpose:** a concrete, checkable gate before this backend is deployed to a real environment. Each item states whether it's been verified by actual execution in this environment, or reviewed only (see QA discipline note at the bottom).

---

## Code correctness

- [x] Full test suite passes: **276/276** (216 unit, 60 integration). **Executed**, twice consecutively for stability, against a real PostgreSQL 16 database.
- [x] Test coverage: **84%** overall. **Executed** (`pytest --cov`).
- [x] Zero known open issues (`KNOWN_ISSUES.md`) — all 5 prior entries resolved and individually re-verified this pass. **Executed.**
- [x] Database migrations run cleanly from an empty database, and reverse cleanly back to empty (`alembic upgrade head` → `alembic downgrade base` → `alembic upgrade head`, all with zero errors). **Executed.**
- [x] `alembic check` (model/migration drift detector) passes with zero differences. **Executed.**
- [x] Real end-to-end scan verified: a real scan against a real target completes, produces real findings, computes a real risk score, and both PDF and JSON reports render correctly from it. **Executed.**

## Security

- [x] `JWT_SECRET_KEY`: production refuses to start with the placeholder value or a key under 32 bytes. **Executed** (dedicated tests).
- [x] `DATABASE_URL` and `JWT_SECRET_KEY` are `SecretStr`-typed — confirmed neither appears in plaintext in the `Settings` object's default string representation. **Executed** (direct repr check).
- [x] `DEBUG=true` cannot start in production. **Executed** (dedicated test).
- [x] `CORS_ALLOWED_ORIGINS=["*"]` cannot start in production (severe hole combined with `allow_credentials=True`). **Executed** (dedicated test).
- [x] Login timing side-channel closed (KI-002) — response time no longer distinguishes a real username from a nonexistent one. **Executed** (timing regression test).
- [x] Refresh token reuse (post-rotation) now triggers `revoke_all_for_user` as a compromise signal (KI-003). **Executed**, including the negative case (a merely-expired token does not over-trigger this).
- [x] All 6 required security response headers implemented and verified present on both success and error responses. **Executed.**
- [x] SSRF/scope guard: private/loopback/link-local/cloud-metadata ranges rejected, with DNS-rebinding re-validation at connection time, not just submission time. **Executed** (pre-existing coverage, reconfirmed).
- [x] Every protected API route confirmed to require authentication. **Reviewed directly against source**, cross-checked against a (corrected, after an initial false-positive) systematic scan of every route file.
- [x] Risk Engine has no client-influenceable input path — confirmed by tracing every route/schema that touches scan/finding creation. **Reviewed.**

## Docker / deployment

- [x] Dockerfile installs WeasyPrint's actual runtime dependencies (Cairo, Pango, GdkPixbuf, libffi) — previously missing entirely, which would have crashed PDF generation in the real container on first use. **Reviewed and corrected**; not executed (no `docker` binary in this environment — see QA note).
- [x] Dockerfile runs as non-root (`appuser`). **Reviewed** (pre-existing).
- [x] Dockerfile has a `HEALTHCHECK`. **Reviewed and added.**
- [x] `.dockerignore` added (previously missing). **Reviewed and added.**
- [x] `docker-compose.yml`'s base file no longer hardcodes Uvicorn's `--reload` or bind-mounts the source tree — both were dev-only patterns live in any environment using the file as-is, including production. **Reviewed and corrected.**
- [x] `.env.example` corrected (one stale value, `JWT_ACCESS_TOKEN_EXPIRE_MINUTES`, fixed) and completed (13 previously-undocumented settings added). **Executed** (verified by actually parsing the completed file into a real `Settings` object).

## Documentation

- [x] `ThreatModel.md` updated to v1.1.0 — WebSocket Security, Security Headers, Risk Engine, expanded Report Engine, and Operational Security sections added; all v1.0.1 content preserved.
- [x] `KNOWN_ISSUES.md` — all issues resolved and documented with resolution detail.
- [x] `.env.example` reviewed and corrected (see above).
- [x] `DEPLOYMENT_GUIDE.md`, `INSTALLATION_GUIDE.md`, `RELEASE_READINESS_REPORT.md` — produced alongside this checklist.

## Known, accepted limitations (not blockers — see `RELEASE_READINESS_REPORT.md` for full detail)

- [ ] `REPORTS_STORAGE_DIR` defaults to `/tmp` (non-durable) — must be overridden to a persistent volume in production. Documented in `.env.example`, `ThreatModel.md`, and the deployment guide.
- [ ] No fine-grained multi-user authorization model — accepted for Phase 1's genuinely-single-admin scope; explicitly flagged as required before any multi-user release.
- [ ] WebSocket ticket store and CVE rate limiter are in-process, single-worker-process only — documented, not hidden; would need a shared backend (e.g. Redis) for a multi-replica deployment.
- [ ] `nvd_client.py`/`circl_client.py` are schema-verified against real, current API documentation, but this specific sandbox cannot reach either host directly to make a live call. Recommend one live smoke test from an environment with normal outbound internet access before first production traffic.

---

## QA discipline note

Per this release-engineering mandate's explicit instruction: items above are marked **Executed** only where a real test was actually run and observed to pass in this environment (this includes every Python-level check — the full test suite, coverage, migrations, the settings guards, the `.env.example` parse check). Items marked **Reviewed** were checked by reading and reasoning about the actual source, but could not be executed here — primarily anything requiring the `docker` binary, which is not available in this environment (confirmed directly: `docker --version` → not found). This distinction is deliberate and should not be collapsed when this checklist is used to sign off on a release — a "Reviewed" item still needs a real run on a machine with Docker before full confidence is warranted.
