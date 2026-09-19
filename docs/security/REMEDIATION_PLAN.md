# Remediation Plan

Owner: Claude D — Security Audit. Priority order matches `RISK_MATRIX.md`.

## P0 — Blocking (must resolve before any deployment)

### SEC-001 — Missing `rate_limit_change_password`
- **Status: DONE this pass.**
- Fix: added the missing function to `app/core/rate_limit.py` + settings + regression test.
- **Action required from whoever owns CI/execution:** run the full suite against this exact patched package and publish a real, current pass/fail count. Do not carry forward the "249/249" or "276/276" figures from prior packages without re-running — SEC-001 means those numbers cannot be assumed to apply to this specific codebase state.
- Owner: (already applied) — verification owner: whoever has a real Python/DB environment.
- Effort: verification only, ~5 minutes once an environment exists.

## P1 — High priority (before a multi-user / internet-facing release)

### SEC-004 — Per-username brute-force throttling
- **In-process half: DONE pass 2.** `rate_limit_login_username()` added — a second, username-keyed sliding window (10 attempts/hour default) alongside the existing per-IP limiter on `/auth/login`, either can 429 independently.
- **Still open:** requires a shared store (Redis) once deployed with `uvicorn --workers N>1` or multiple replicas — in-process is correct for the current single-process deployment, consistent with the existing rate limiter's own documented scope, but not multi-worker-safe.
- Owner: this role (in-process half, done) / Claude B (Redis infrastructure piece — see "Required From Other Claudes" below, unchanged).
- Effort remaining: the Redis dependency for multi-worker safety, a bigger infrastructure item than the code change itself.

## P2 — Medium priority (hardening, not urgent)

### SEC-002 — Rate-limit `/auth/refresh`
- **DONE pass 2.** `rate_limit_refresh()` added, IP-keyed like login, wired as a route dependency (`REFRESH_RATE_LIMIT_ATTEMPTS=20`/`_WINDOW_SECONDS=300` — more lenient than login's 5/300 since a legitimate SPA calls this routinely via token-refresh interceptors).

### SEC-003 — CSRF token on `/auth/refresh`
- Optional defense-in-depth on top of the already-effective `SameSite=Strict` cookie. A double-submit-cookie or synchronizer-token pattern scoped to just this one cookie-authenticated endpoint. Not required for the current threat model, but cheap insurance against a future browser/proxy misconfiguration.

## P3 — Low priority / track, don't act yet

### SEC-005 — IPv4-only SSRF-guard resolution
- No action required now (fails closed). If/when IPv6 target support is added, this must be done together with extending `_is_blocked_ip` test coverage for IPv6 private/ULA/link-local ranges in the same change — do not add `getaddrinfo` without that.

### A06 (OWASP) — No automated dependency-vulnerability scan in CI
- Add `pip-audit` (or equivalent) as a CI step. Not this role's infrastructure to wire up (Claude B — Performance & Infrastructure owns CI/Docker), but flagged here as a security-audit finding that needs a home. See "Required From Other Claudes" below.

## Not This Pass — Requires Execution/Infrastructure Not Available Here

- Live confirmation of the actual current test pass/fail count (P0 verification above).
- `pip-audit`/`safety` run against `requirements.txt`'s pinned versions.
- Any dynamic/fuzz testing (Burp/ZAP — see the companion guides in this folder for how to run these once a live instance exists).
- Frontend security review (XSS via rendered scan/report content, token storage in the SPA, `postMessage` usage if any) — explicitly out of this role's ownership; recommend routing to whoever owns frontend security or a dedicated pass.

## Required From Other Claudes

**REQUIRED FROM**
**Claude:** B (Performance & Infrastructure)
**Reason:** SEC-004's full fix (multi-worker-safe, username-keyed rate limiting) and the A06 dependency-audit CI step both need infrastructure this role doesn't own — a shared cache (Redis) and CI pipeline configuration respectively.
**Files Needed:** Current `docker-compose.yml` / CI config, to know whether Redis is already planned/available before proposing a specific implementation.
**Why Needed:** Avoid proposing a Redis dependency that duplicates or conflicts with an infrastructure decision already made elsewhere.
**Can I continue without it?** YES — SEC-004's *in-process* half (the second limiter tier) can be implemented and reviewed independently; only the multi-worker-safe backing store is blocked.
**Temporary workaround possible?** YES — ship the username-keyed limiter in-process now (correct for the current single-process deployment), document the multi-worker gap explicitly the same way the existing rate limiter and WS ticket store already do, revisit when Claude B's infrastructure is ready.
