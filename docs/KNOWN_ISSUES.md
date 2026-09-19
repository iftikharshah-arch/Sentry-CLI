# Known Issues

Maintained by: Architecture Reviewer / Integration Manager, and now also the Backend Security & Release Engineer (this update), and now also Claude D / Security Audit (SEC-001, this pass). Each entry reflects something confirmed by reading and, where stated, running the actual source — not a claim taken on faith from a status report.

---

## RESOLVED (this pass — Claude D / Security Audit)

### SEC-001 — `app/api/v1/auth.py` imports/calls `rate_limit_change_password`, which did not exist anywhere in the codebase

**Status: RESOLVED.** Confirmed via direct read and an AST parse of `app/core/rate_limit.py` (not just `grep`, to rule out a dynamic-definition trick) that the module defined only `rate_limit_login` and `rate_limit_scan_creation`. Since `app/main.py` imports `auth_router` from `app.api.v1.auth` at module load time, this was an unconditional `ImportError` on application startup — **the app could not boot in the state this package was received in**, in any environment or configuration. This directly conflicts with this same document's and `RELEASE_READINESS_REPORT.md`'s "249/249 passing" / "no known blocking defects" framing; either those figures predate this file's current state, or test collection would have failed outright. Whoever runs this package's test suite next should treat any prior pass/fail count as unverified until re-run against this exact patched code.

Fixed by adding `rate_limit_change_password(user_id: str)` to `app/core/rate_limit.py`, following the existing `_SlidingWindowLimiter` pattern exactly (keyed by `user_id`, not IP — see the function's own docstring for why), plus matching `CHANGE_PASSWORD_RATE_LIMIT_ATTEMPTS`/`_WINDOW_SECONDS` settings in `app/config/settings.py` (defaults: 5 / 300s, matching the login limiter). No API contract, schema, or status-code change — the route already documented a 429 response in `API_CONTRACTS.md`/its own OpenAPI `responses={}` dict; this fix makes that documented behavior real rather than an unreachable code path.

**Verified:** Added `tests/unit/test_rate_limit.py::TestRateLimitChangePassword` (3 cases: under-limit allowed, over-limit 429, independent per-user keys) plus confirmed via `python3 -m py_compile` and an AST re-check that the function now exists and the modified files parse correctly. **Not verified by a real pytest run** — no Python environment was available in this review (same standing limitation noted throughout this document's history). See `docs/security/FINAL_SECURITY_REPORT.md` and `docs/security/REMEDIATION_PLAN.md` for the full writeup and what's still needed from a real execution environment.

**Location:** `app/core/rate_limit.py`, `app/config/settings.py`, `tests/unit/test_rate_limit.py`

---

### SEC-002 — `POST /auth/refresh` had no rate limit

**Status: RESOLVED.** Added `rate_limit_change_password`-pattern `rate_limit_refresh()` (IP-keyed, `REFRESH_RATE_LIMIT_ATTEMPTS=20`/`_WINDOW_SECONDS=300` — more lenient than login's 5/300 since a legitimate SPA calls this routinely via a 401-retry-refresh interceptor), wired as a route dependency on `/auth/refresh`. Not a demonstrated brute-force vulnerability (refresh tokens are unguessable), but closes the one inconsistency in an otherwise fully-rate-limited auth surface. **Verified:** `tests/unit/test_rate_limit.py::TestRateLimitRefresh`. Not live-verified (no execution environment available — see `docs/security/FINAL_SECURITY_REPORT.md` §6).

**Location:** `app/core/rate_limit.py`, `app/config/settings.py`, `app/api/v1/auth.py`, `tests/unit/test_rate_limit.py`

---

### SEC-004 — No per-username brute-force throttle, only per-IP (in-process half)

**Status: RESOLVED (in-process half only — see below for what remains open).** Added `rate_limit_login_username()`, a second sliding-window tier keyed by the submitted username (`LOGIN_USERNAME_RATE_LIMIT_ATTEMPTS=10`/`_WINDOW_SECONDS=3600`), called from within `login()` alongside the pre-existing IP-keyed `rate_limit_login`. Either limiter can 429 independently — this closes the gap where a distributed (many-source-IP) credential-stuffing attempt against one known username was not meaningfully throttled by the IP-keyed limiter alone.

**Deliberately left open:** like every rate limiter in this module, this is in-process only (module-level `defaultdict` state) — correct for the current single-process deployment (`docker-compose.yml`), but would need a shared store (Redis) under `uvicorn --workers N>1` or multiple replicas. Routed to Claude B in `docs/security/REMEDIATION_PLAN.md`'s "Required From Other Claudes" section rather than silently left as a gap.

**Verified:** `tests/unit/test_rate_limit.py::TestRateLimitLoginUsername`. Not live-verified.

**Location:** `app/core/rate_limit.py`, `app/config/settings.py`, `app/api/v1/auth.py`, `tests/unit/test_rate_limit.py`

---

## RESOLVED (prior pass)

### KI-001 — `http_method_scanner.py` reports SUCCESS even when its only real check silently failed

**Status: RESOLVED.** Both remaining recommendations from the prior partial fix are now implemented:
- (a) The exception is now logged (`logger.warning("http_method_options_request_failed", extra={"target": ..., "error": str(exc)})`) — real server-side visibility into *why* the check failed, not just that it did.
- (b) The module now returns `ModuleStatus.FAILURE` with `error_message` set when the OPTIONS request itself fails, instead of `SUCCESS`. This is consistent with how every other fully-failed module is already treated by `orchestrator.py` (`scan_module_row.status = "FAILED"`, `had_error = True`, contributing to `COMPLETED_WITH_ERRORS`). A failed check and a legitimate negative result ("server responded, no Allow header present") are now genuinely distinguishable at the module-status level, not just in a `raw_data` flag underneath a status that claimed success either way.
- The redundant `except (dns.exception.DNSException, Exception)` in `dns_scanner.py`, flagged as a minor cleanup in the same finding, is also fixed (`Exception` alone; the now-unused `dns.exception` import was removed too).

**Verified:** `tests/unit/test_http_method_scanner.py::test_request_failure_returns_failure_status_and_logs` — confirms `ModuleStatus.FAILURE`, `error_message` is populated, and the warning is actually logged with the real exception detail (`caplog`-based). Executed for real against a real (mocked-transport) request; not just reviewed.

**Location:** `app/scanners/http_method_scanner.py`, `app/scanners/dns_scanner.py`

---

### KI-002 — Login response timing leaks whether a username exists

**Status: RESOLVED.** `AuthService.authenticate()` no longer short-circuits. `verify_password` (the deliberately slow Argon2id comparison) now always runs — against the real user's hash when one exists, against a fixed dummy hash (`passwords.DUMMY_HASH_FOR_TIMING_SAFETY`, precomputed once at process start, not per request) when no such user exists. The response body was already correctly identical for both cases; now the response *time* is too.

**Verified:** `tests/unit/test_auth_service.py::TestAuthenticate::test_unknown_username_takes_comparable_time_to_wrong_password` — a real timing measurement (5 iterations each path, asserts the slower path is within 3x of the faster one; a generous tolerance chosen specifically to avoid sandbox-jitter flakiness while still easily catching the original bug, where skipping Argon2 entirely made the unknown-user path one to two orders of magnitude faster). Executed for real, not estimated.

**Location:** `app/services/auth_service.py` (`AuthService.authenticate`), `app/security/passwords.py` (new `DUMMY_HASH_FOR_TIMING_SAFETY` constant)

---

### KI-003 — Refresh token reuse (post-rotation) is rejected but not treated as a compromise signal

**Status: RESOLVED.** Added `RefreshTokenRepository.get_by_raw_token_regardless_of_validity()`, which — unlike `get_valid_by_raw_token` — does not filter out a revoked/expired token, so callers can distinguish "never existed" from "found but specifically revoked." `AuthService.refresh()` now uses this: when the normal valid-token lookup fails, it checks whether the token exists and is specifically `revoked=True` (not merely expired — an expired-but-never-revoked token is just a stale session, not a compromise signal, and must not trigger the same response). If so, it calls the already-existing `revoke_all_for_user()` before raising the same client-facing error as before — the error message and status code are unchanged; this only adds a server-side side effect matching standard OAuth rotation-security guidance (RFC 6749 §10.4).

**Verified:**
- `test_revoked_token_reuse_triggers_revoke_all_for_user` — confirms an unrelated, otherwise-active session for the same user gets revoked too, not just the replayed token.
- `test_expired_but_not_revoked_token_does_not_trigger_revoke_all` — the important negative case: confirms a merely-expired token does *not* trigger mass revocation.

Both executed for real against a real Postgres session, not mocked.

**Location:** `app/repositories/refresh_token_repository.py`, `app/services/auth_service.py` (`AuthService.refresh`)

---

### KI-004 — PDF report generation has zero automated test coverage

**Status: RESOLVED.** Added `tests/integration/test_reports.py::TestGetReport::test_get_pdf_after_eager_generation`, mirroring the existing JSON eager-generation test but for the format with an actual history of silently breaking (`pydyf<0.11.0`, Kozea/WeasyPrint#2620). Matches the level of verification KI-004 itself asked for: confirms `200`, `content-type: application/pdf`, the response body starts with the real `%PDF-` magic bytes, and is above a minimum size threshold (not a trivial/empty file).

**Verified:** Executed for real, against a real completed scan with real findings, through the real WeasyPrint rendering path — not mocked, not skipped. Passed in ~17 seconds (the time for a real scan to complete plus eager report generation). This is now a permanent regression guard for exactly the failure mode that happened once already, silently, until someone went looking.

**Location:** `tests/integration/test_reports.py`

---

### KI-005 — `refresh_token_repository`'s actual behavior (rotation, expiry, revoked-token rejection) is untested; only its hash function is

**Status: RESOLVED**, via the same test additions that closed KI-003 (the two are tightly coupled — KI-003's fix couldn't be verified without exactly this coverage). `tests/unit/test_auth_service.py` now covers, against a real Postgres session: a valid unexpired token resolves and rotates correctly; an expired token is rejected; a revoked token is rejected; and — the KI-003 addition — a revoked token specifically triggers `revoke_all_for_user()`, while an expired-but-not-revoked one specifically does not.

One deviation from the original recommendation, noted for transparency: KI-005 suggested this likely belongs in `tests/integration/`, since it needs a real database session. It's in `tests/unit/test_auth_service.py` instead, consistent with this project's established convention (also followed by `test_correlator.py`, `test_dependencies.py`) of keeping service/repository-layer tests that use a real `db_session` fixture in `tests/unit/`, reserving `tests/integration/` specifically for tests that go through the full HTTP API. Functionally equivalent coverage either way — same real database, same real code paths — just a different directory than originally suggested.

`test_refresh_token_hashing.py` (the original 3 tests against `hash_token()` alone) is unchanged and still correct as far as it goes; this resolution adds the missing repository-behavior coverage alongside it, not instead of it.

**Location:** `tests/unit/test_auth_service.py`

---

## Reviewed and confirmed NOT an issue

Unchanged from the prior version of this document — still accurate as of this pass, re-confirmed rather than re-litigated:

- `port_scanner.py`, `service_scanner.py`, `tls_scanner.py`'s
  `except Exception: pass` around `writer.wait_closed()` — cleanup-only,
  after the real result is already captured.
- `service_scanner.py`'s per-port `_grab_banner` returning `None` on
  connection failure — expected and honestly reported (many ports don't
  respond to a banner grab; that's not a scan failure).
- `dns_scanner.py`'s per-record-type resolution failures — same pattern,
  and the module's summary (`"Resolved N/8 record types"`) is honest
  about partial results rather than claiming a clean success.
- `recommendations.py`'s `except KeyError: return _FALLBACK_TEMPLATE` —
  a text-formatting fallback, not scan-result-affecting.
- The broad catches in `orchestrator.py` — all log via
  `logger.exception(...)` before handling, none silently swallow.
- The scan-progress WebSocket route appearing to lack `get_current_user`
  — it uses a deliberate, correctly-implemented alternate mechanism
  (ADR-0016 single-use scan-scoped tickets, issued by a separate
  endpoint that *is* behind `get_current_user`) because a stateless JWT
  can't be atomically "consumed" the way the ticket store's design
  requires. Verified the atomicity claim itself (`dict.pop()`, no
  `await` between lookup and removal) and the honestly-disclosed
  multi-worker-process limitation (needs Redis at that point — named as
  a future item, not hidden).
- JWT algorithm confusion — algorithm is explicitly pinned
  (`algorithms=[settings.JWT_ALGORITHM]`), not accepted from the token.
- Token-type confusion (using a refresh token where an access token is
  expected, or vice versa) — explicitly checked via `expected_type`.
- Refresh-token cookie flags — `httponly`, `secure`, `samesite=strict`,
  and scoped `path` are all correctly set.

---

## OPEN

None as bugs/defects. SEC-001, SEC-002, and SEC-004 (in-process half) are resolved
above. Two hardening recommendations remain open by design, tracked in
`docs/security/RISK_MATRIX.md` and `docs/security/REMEDIATION_PLAN.md` rather than
duplicated here: SEC-003 (CSRF token as defense-in-depth — Info severity, no
demonstrated vulnerability given `SameSite=Strict` + bearer-token design) and SEC-005
(IPv4-only SSRF-guard DNS resolution — Low, fails closed, no action needed unless
IPv6 target support is ever added). SEC-004's multi-worker-safe half also remains
open, requiring Redis — routed to Claude B, not a defect in the current single-process
deployment.
