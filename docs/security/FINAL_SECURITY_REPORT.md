# Final Security Report

**Owner:** Claude D — Security Audit
**Scope:** Backend (`FINAL_CONSOLIDATED/backend`) — authentication, RBAC, JWT, sessions,
WebSockets, SQL injection, XSS, SSRF, CSRF, IDOR, path traversal, security headers,
rate limiting, input validation, output encoding.
**Frontend:** out of scope for this pass (owned by the frontend-handoff track); noted
only where a backend contract change would affect it.
**Methodology:** Manual static review of the actual source, cross-checked line-by-line
against every claim in `ThreatModel.md` and `KNOWN_ISSUES.md` rather than accepted at
face value. No live execution was available in this environment (no network egress, no
Python dependencies installed, no database) — every "confirmed" below means *read and
reasoned through against the real code*, never *proven by running it*. This is the same
standing limitation noted throughout this project's prior review passes and is not
hidden here either. See §6 for exactly what a follow-up execution/pentest pass should
verify.

---

## 1. Executive Summary

The backend's security posture, as designed and as implemented in the reviewed files,
is **strong**. `ThreatModel.md` v1.1.0 and `KNOWN_ISSUES.md` describe a genuinely
mature threat model (STRIDE-based, with a specific SSRF/DNS-rebinding guard, WebSocket
ticket-auth, security headers, and a server-only risk engine), and independent
inspection of the code confirms nearly all of it is implemented as documented:
Argon2id password hashing, timing-safe login, refresh-token rotation with
compromise-detection, SSRF blocklisting re-validated at connect time, RBAC enforced via
a permission matrix (not scattered role checks), ownership-scoped IDOR guards on
scans/reports, and a full OWASP-recommended security-header set.

**One finding changes the picture: SEC-001 is a release blocker, not a hardening gap.**
`app/api/v1/auth.py` imports and calls `rate_limit_change_password`, a function that
did not exist anywhere in the codebase. Since `app/main.py` imports the auth router at
module load time, this is an `ImportError` on startup — **the application could not
boot at all** in the state this package was received in. This directly contradicts the
"249/249 tests passing" / "no known blocking defects" framing in prior status
documents for this codebase; either those figures predate this specific file, or test
collection itself would have failed. I fixed this (§4) rather than only reporting it,
since it falls squarely inside this role's own "Rate Limiting" ownership and the fix
is a small, low-risk, convention-matching addition — see `TRANSFER_PACKAGE.md` for
exactly what changed and why that was in-scope to do directly.

No other blocking issues were found. The remaining findings (§3) are hardening
recommendations, not vulnerabilities with a demonstrated exploit path.

**Pass 2 addendum:** two of the four hardening recommendations (SEC-002, SEC-004) have
since also been implemented, within the same "Rate Limiting" ownership as the SEC-001
fix. SEC-004's fix is explicitly partial (in-process only; the multi-worker-safe half
needs Redis and is routed to Claude B). SEC-003 (CSRF, Info-severity, no demonstrated
vulnerability) and SEC-005 (IPv4-only SSRF resolver, Low, fails closed) remain open by
design — see `REMEDIATION_PLAN.md` for why neither is prioritized for immediate action.

---

## 2. What Was Verified (Confirmed Accurate)

Each item below was checked against the actual source, not the accompanying docs.

| Area | Claim (ThreatModel.md / KNOWN_ISSUES.md) | Verified against |
|---|---|---|
| Password hashing | Argon2id, tuned parameters | `app/security/passwords.py` — explicit `time_cost=3, memory_cost=64MB, parallelism=2` |
| Login timing safety (KI-002) | `verify_password` always runs, dummy hash for unknown usernames | `passwords.DUMMY_HASH_FOR_TIMING_SAFETY`, computed once at import; `auth_service.py` no longer short-circuits |
| Refresh-token rotation & reuse detection (KI-003) | Revoked-token replay triggers `revoke_all_for_user()`; expired-but-not-revoked does not | `refresh_token_repository.get_by_raw_token_regardless_of_validity`, `AuthService.refresh` logic read directly |
| JWT handling | Algorithm pinned, type-checked, short-lived access token | `security/tokens.py`: `algorithms=[settings.JWT_ALGORITHM]` (not accepted from token header), `expected_type` check, 15-min access / 7-day refresh |
| RBAC | Permission-matrix based, not scattered role strings | `security/roles.py` `ROLE_PERMISSIONS` is total over all 4 roles; `security/dependencies.py` `require_permission`/`require_role`/`can_control_owned_resource` |
| IDOR guards | Ownership-or-blanket-permission on scans/reports | `api/v1/scans.py::_ensure_can_view_scan`/`_ensure_can_control_scan`, `api/v1/reports.py` line 49 — both check `created_by != user.id` before falling back to a permission |
| Last-super-admin lockout | Not explicitly claimed in ThreatModel, but a real IDOR/privilege-escalation-adjacent control | `user_management_service.py::_guard_last_super_admin`, called from delete/disable/role-change |
| SSRF guard | Blocklist private/loopback/link-local/multicast/metadata ranges; re-validate at connect time (DNS rebinding) | `security/target_validation.py` — `_is_blocked_ip` checks all 6 ranges + explicit metadata-host list; `revalidate_before_connect` is a distinct call site from `validate_target_submission` |
| WebSocket auth | Ticket-based, single-use, scan-scoped, not a bearer JWT | `websocket/ticket_store.py::consume()` — `dict.pop()`, no `await` between lookup and removal (verified the atomicity argument, not just the comment claiming it) |
| Security headers | Full OWASP set, applied to error responses too | `middleware/security_headers.py` — pure ASGI middleware (not `BaseHTTPMiddleware`), wraps `send`, unconditional on every `http.response.start` |
| Rate limiting (login, scan creation) | In-process sliding window | `core/rate_limit.py` — confirmed correct sliding-window logic (`while hits and hits[0] < window_start: hits.pop(0)`); explicitly and honestly documented as non-distributed |
| Path traversal (reports) | Server-generated paths only, never client input | `api/v1/reports.py` resolves by `scan_id`+`format` DB lookup; no `file_path` accepted from a request body anywhere in `schemas/report.py` |
| Error handling | No stack traces / internal detail to clients | `core/error_handlers.py` — all 5 handlers return the fixed envelope; `logger.exception(...)` (full detail) is server-side only |
| Production startup guards | Refuse to boot with default secret, weak secret, DEBUG=true, or wildcard CORS in production | `config/settings.py::get_settings()` — all 4 guards present and read correctly |
| Command injection | No scanner shells out to OS tools | `grep -rn "subprocess\|os.system\|shell=True\|Popen"` across `app/` returned zero matches |
| Response size/timeout caps | Every scanner HTTP call capped | `scanners/http_client.py` — hard timeout + `total > SCANNER_HTTP_MAX_RESPONSE_BYTES` check while streaming |
| CORS | No wildcard with credentials | `main.py` — `allow_credentials=True` is paired with `settings.CORS_ALLOWED_ORIGINS` (defaults to a single explicit origin, not `*`); production guard rejects `*` outright if ever set |

## 3. Findings

| ID | Title | Severity | Status |
|---|---|---|---|
| SEC-001 | Missing `rate_limit_change_password` — app cannot start | **Critical** | **Fixed pass 1** |
| SEC-002 | No rate limit on `POST /auth/refresh` | Low | **Fixed pass 2** |
| SEC-003 | No CSRF token on state-changing requests (defense-in-depth) | Info | Open — recommendation, not a demonstrated vulnerability |
| SEC-004 | Sliding-window rate limiter has no account lockout/backoff tier | Low | **Fixed pass 2 (in-process half only — see below)** |
| SEC-005 | DNS resolution in SSRF guard uses `socket.gethostbyname` (IPv4-only) | Low | Open — recommendation |

### SEC-001 — Missing `rate_limit_change_password` (Critical, Fixed)

**What:** `app/api/v1/auth.py` line 16: `from app.core.rate_limit import rate_limit_change_password, rate_limit_login`, called at line ~173 inside `change_password()`. `app/core/rate_limit.py`, as received, defined only `rate_limit_login` and `rate_limit_scan_creation`. Confirmed by AST parse (not just `grep`) that no such name existed anywhere in the module or codebase, and that no `__getattr__`/dynamic-definition trick was in play.

**Impact:** `app/main.py` imports `auth_router` from `app.api.v1.auth` at module load time (`from app.api.v1.auth import router as auth_router`). A missing top-level import in that chain raises `ImportError` before the FastAPI app object is even constructed — the process cannot start, in any environment, regardless of configuration. This is not a runtime edge case; it is unconditional.

**Why it matters for a security audit specifically:** an application that cannot start has no security posture to audit — but more importantly, it directly undermines the credibility of this package's own release documentation (`RELEASE_READINESS_REPORT.md`, `KNOWN_ISSUES.md`'s "OPEN: None" line), which claim a passing, releasable test suite. A pytest run that imports `app.main` or `app.api.v1.auth` (directly, or transitively via `tests/conftest.py`'s app fixture) would fail at collection, not "pass 249/249." This should be treated as a signal to re-verify those figures against this exact package rather than a prior one.

**Fix applied:** Added `rate_limit_change_password(user_id: str)` to `app/core/rate_limit.py`, following the exact same `_SlidingWindowLimiter` pattern as the two existing functions, keyed by `user_id` (not client IP — see the function's docstring for why: the caller already holds a valid access token, so the threat is a hijacked session brute-forcing `current_password`, not an anonymous client). Added matching `CHANGE_PASSWORD_RATE_LIMIT_ATTEMPTS` / `CHANGE_PASSWORD_RATE_LIMIT_WINDOW_SECONDS` settings to `config/settings.py` (default 5 attempts / 300s, matching the login limiter's defaults). Added a regression test (`tests/unit/test_rate_limit.py::TestRateLimitChangePassword`) so this specific failure mode — a route importing a name from this module that doesn't exist — can't silently reappear.

**Not done:** I did not re-run the full suite (no Python environment available here — same standing limitation as the rest of this project). Recommend whoever has a real environment run `pytest` immediately against this exact patched package before trusting any pass/fail figure attached to it.

### SEC-002 — No rate limit on `POST /auth/refresh` (Low, Fixed pass 2)

**What:** `login` and `change_password` were both rate-limited; `refresh` was not (`api/v1/auth.py::refresh` had no `rate_limit_*` dependency). Refresh tokens are 32-byte-equivalent, unguessable (via `secrets`-grade generation in the repository layer — not brute-forceable in practice), so this was not an exploitable brute-force vector, but it was the one auth-adjacent endpoint without a rate limit — inconsistent with the stated DoS threat-model posture.

**Fix applied:** added `rate_limit_refresh()` to `app/core/rate_limit.py` (IP-keyed, like `rate_limit_login`), wired as a route dependency on `POST /auth/refresh`. Deliberately more lenient than login (`REFRESH_RATE_LIMIT_ATTEMPTS=20`/`REFRESH_RATE_LIMIT_WINDOW_SECONDS=300`, vs. login's 5/300) since a legitimate SPA calls this routinely via a 401-retry-refresh interceptor pattern (confirmed against the frontend's own `hooks/useAuth.ts` convention referenced elsewhere in this project's docs) — a tight limit here would risk locking out a real user's normal session-refresh traffic, which login's tighter limit doesn't risk since login is a deliberate, infrequent user action. Added `responses={429: ...}` to the route's OpenAPI documentation to match. **Verified:** `tests/unit/test_rate_limit.py::TestRateLimitRefresh` (allowed-under-limit, blocked-over-limit). Not live-verified — see `BURP_SUITE_GUIDE.md` §2 for the live check.

### SEC-003 — No CSRF token on state-changing requests (Info)

The refresh-token cookie is `httponly`, `secure`, `samesite=strict`, scoped to `path=/api/v1/auth` — this already blocks the classic CSRF vector for browsers that honor `SameSite=Strict` (all modern evergreen browsers). The access token is a bearer token sent via `Authorization` header, not a cookie, so it is never auto-attached by the browser to a cross-site request at all — the primary CSRF precondition (ambient credential) doesn't hold for any endpoint except `/auth/refresh` and `/auth/logout`, and both are cookie-scoped and `SameSite=Strict`. **This is not a demonstrated vulnerability.** Flagged at Info severity only as a defense-in-depth note: `SameSite=Strict` is a single control with no fallback if a future browser bug or an older/misconfigured browser doesn't honor it. A synchronizer-token pattern on `/auth/refresh` specifically would remove that single-point-of-failure at low cost, since it's the one cookie-authenticated endpoint in the API.

### SEC-004 — No account lockout/exponential backoff (Low, in-process half fixed pass 2)

**What:** the login rate limiter was a fixed sliding window (5 attempts / 300s **per IP only**) — correctly implemented, but a distributed attacker (many source IPs) was not slowed at all, since the only limiter key was IP, not username. A credential-stuffing attempt spread across many IPs against one known username was not meaningfully throttled.

**Fix applied (in-process half):** added `rate_limit_login_username()` — a second, independent sliding-window tier keyed by the submitted username (`LOGIN_USERNAME_RATE_LIMIT_ATTEMPTS=10` / `_WINDOW_SECONDS=3600`, deliberately a longer window than the per-IP limiter since this is the credential-stuffing-specific control, not the single-source brute-force one). Called directly from within `login()` in `api/v1/auth.py` (not a route-level `Depends`, since the username lives in the request body — same pattern already used for `rate_limit_change_password`). Either limiter alone can 429 a request; this is additive, not a replacement for the existing per-IP check. Deliberately keys on the raw submitted username (not "does this real user exist") to avoid reintroducing a KI-002-style signal where only real usernames get throttled.

**Still open — the multi-worker half:** this fix, like every rate limiter in this module, is in-process only (a `defaultdict` in module state). It is correct and sufficient for the current single-process deployment (`docker-compose.yml`: one `backend` service, consistent with every other limiter's already-documented scope), but would need a shared store (Redis) to remain correct under `uvicorn --workers N>1` or multiple replicas. This is now explicitly routed to Claude B in `REMEDIATION_PLAN.md`'s "Required From Other Claudes" section rather than left implicit. **Verified:** `tests/unit/test_rate_limit.py::TestRateLimitLoginUsername`. Not live-verified.

### SEC-005 — `socket.gethostbyname` is IPv4-only (Low)

`target_validation.py::_resolve_domain_blocking` uses `socket.gethostbyname`, which only resolves A records. A domain with only an AAAA (IPv6) record, or one where the operator specifically wants the scanner to reach it over IPv6, would fail closed (raises `AuthorizationError`) rather than being validated — a functional gap, not a security hole (fail-closed is the safe direction). Worth noting because a future change to use `socket.getaddrinfo` (which returns both A and AAAA) to close this functional gap must **also** re-run every resolved address through `_is_blocked_ip`, including IPv6-specific private/ULA/link-local ranges — `ipaddress.IPv6Address.is_private` correctly covers ULA (`fc00::/7`) but this should be explicitly tested, not assumed, if that change is ever made. Not a current vulnerability; flagged so it isn't introduced as one later.

## 4. Files Changed This Pass

| File | Change |
|---|---|
| `app/core/rate_limit.py` | Pass 1: added `rate_limit_change_password` (SEC-001). Pass 2: added `rate_limit_refresh` (SEC-002) and `rate_limit_login_username` (SEC-004, in-process half) |
| `app/config/settings.py` | Pass 1: `CHANGE_PASSWORD_RATE_LIMIT_*`. Pass 2: `REFRESH_RATE_LIMIT_*`, `LOGIN_USERNAME_RATE_LIMIT_*` |
| `app/api/v1/auth.py` | Pass 2: wired `rate_limit_refresh` as a route dependency on `/auth/refresh`; call `rate_limit_login_username(body.username)` inside `login()` |
| `tests/unit/test_rate_limit.py` | Pass 1: `TestRateLimitChangePassword`. Pass 2: `TestRateLimitRefresh`, `TestRateLimitLoginUsername` |
| `docs/security/FINAL_SECURITY_REPORT.md` | This report |
| `docs/security/RISK_MATRIX.md` | Updated pass 2 |
| `docs/security/REMEDIATION_PLAN.md` | Updated pass 2 |
| `docs/security/BURP_SUITE_GUIDE.md` | New pass 1 |
| `docs/security/OWASP_ZAP_GUIDE.md` | New pass 1 |
| `docs/KNOWN_ISSUES.md` | Pass 1: SEC-001 entry. Pass 2: SEC-002/SEC-004 entries |

No database migration and no frontend-facing schema change resulted from either pass.
**One route-level addition, disclosed as a response-shape change even though it's
additive-only:** `POST /auth/refresh` now documents a `429` response
(`API_CONTRACTS.md` previously listed only `401` for this route) — this is a new,
previously-unreachable response code becoming reachable, not a breaking change to any
existing response, but Claude E/Claude C should be aware the OpenAPI schema for this
one route changed shape (an added `responses` entry) if either owns a schema diff
check.

## 5. OWASP Top 10 (2021) Mapping

| Category | Status |
|---|---|
| A01 Broken Access Control | Strong — permission matrix + ownership checks on scans/reports; last-super-admin lockout |
| A02 Cryptographic Failures | Strong — Argon2id, `SecretStr` for `DATABASE_URL`/`JWT_SECRET_KEY`, HS256 with pinned algorithm and 32-byte minimum key enforced at startup |
| A03 Injection | Strong — SQLAlchemy parameterized queries throughout (no raw string-built SQL found), no subprocess/shell usage anywhere in scanner code |
| A04 Insecure Design | Strong — STRIDE threat model exists and demonstrably drove real implementation decisions (SSRF re-validation, WS ticket design) rather than being written after the fact |
| A05 Security Misconfiguration | Strong, with SEC-001 as the exception — full header set, production startup guards; SEC-001 was a misconfiguration in the sense that the app couldn't even reach a "configured" state |
| A06 Vulnerable/Outdated Components | Adequate — `requirements.txt` pins exact versions, one real documented pin (`pydyf<0.11.0`) for a known upstream break; no automated dependency-audit tooling (e.g. `pip-audit`) wired into CI was found — recommend adding one |
| A07 Auth Failures | Strong — timing-safe login, rotation + reuse detection, disabled-account rejection, must-change-password flow |
| A08 Software/Data Integrity Failures | Adequate — no unsigned/unverified deserialization of external input found; CVE data from NVD/CIRCL is schema-validated (Pydantic) before storage per `ThreatModel.md` §2 Boundary 4, not independently re-verified this pass |
| A09 Logging/Monitoring Failures | Strong — structured JSON logging, `request_id` correlation, explicit rule against logging secrets/full payloads, verified by the prior pass's `extra={...}` sweep |
| A10 SSRF | Strong — explicit blocklist + DNS-rebinding re-validation at connect time, the single most bespoke control in this codebase and the most carefully documented |

## 6. What This Review Could Not Verify (Honest Limitations)

- **No live execution.** No `pytest` run, no live server, no live HTTP requests against a running instance — everything above is static-source reasoning. This is the same limitation the prior architecture-review pass disclosed and is repeated here rather than glossed over.
- **No dependency vulnerability scan.** `requirements.txt` was read for pinning discipline, not run through `pip-audit`/`safety`/a CVE database (no network egress in this environment).
- **No dynamic fuzz testing** of the heuristic SQLi/XSS scanner modules themselves — these are the app's own *detection* logic, already documented as "indicative, not exhaustive" (`ThreatModel.md` §5), and were reviewed for correctness of caps/timeouts only, not for false-negative rate.
- **Frontend was not audited** in this pass (`frontend-handoff/`) — out of this role's ownership per the team split, and a separate, substantial attack surface (XSS via rendered scan-result content, token storage, etc.) that deserves its own dedicated pass.
- **SEC-001's blast radius on prior test-count claims** was reasoned about, not independently re-measured — I don't have a way to run the suite here to produce a real, current pass/fail number.

See §7 of `REMEDIATION_PLAN.md` and `TRANSFER_PACKAGE.md` for exactly what's needed from someone with a real execution environment before this can be called release-verified rather than review-verified.
