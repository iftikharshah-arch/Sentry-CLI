# Risk Matrix

Owner: Claude D — Security Audit. Companion to `FINAL_SECURITY_REPORT.md`; scoring
method below, ratings must trace to a specific finding in that report.

## Scoring Method

**Likelihood** × **Impact**, each rated 1–3 (Low/Medium/High), multiplied to a 1–9 raw
score, bucketed as:

| Raw score | Risk level |
|---|---|
| 7–9 | Critical |
| 4–6 | High |
| 2–3 | Medium |
| 1 | Low |

Likelihood considers real-world exploitability given the actual code (not theoretical
possibility). Impact considers confidentiality/integrity/availability of the assets
listed in `ThreatModel.md` §1.

## Matrix

| ID | Finding | Likelihood | Impact | Raw | Risk | Status |
|---|---|---|---|---|---|---|
| SEC-001 | Missing `rate_limit_change_password` — app cannot start | 3 (certain — deterministic `ImportError`, not conditional) | 3 (total availability loss, entire application) | 9 | **Critical** | **Fixed pass 1** |
| SEC-002 | No rate limit on `/auth/refresh` | 1 (refresh tokens are unguessable; no brute-force path exists today) | 2 (unthrottled request volume against one endpoint, not account compromise) | 2 | Medium* | **Fixed pass 2** |
| SEC-003 | No CSRF token (defense-in-depth) | 1 (requires a `SameSite=Strict` bypass, which is not a known practical attack against evergreen browsers) | 2 (would affect refresh/logout only, not data-bearing endpoints, since those use bearer auth) | 2 | Medium* | Open — recommendation |
| SEC-004 | No per-username lockout, only per-IP | 2 (distributed credential stuffing is a real, common attack pattern) | 2 (bounded by Argon2id's cost per attempt and the existing per-IP limiter; not a fast path to compromise) | 4 | High* | **Fixed pass 2 (in-process half only — multi-worker-safe half needs Redis, routed to Claude B)** |
| SEC-005 | IPv4-only SSRF-guard DNS resolution | 1 (fails closed, not open — a gap in scanning capability, not in the guard's safety direction) | 1 (no exploitable path found; would only become relevant if resolution logic changes) | 1 | Low | Open — recommendation |

\* **Risk-level footnote:** SEC-002 through SEC-004 are scored using the standard
likelihood×impact method above for consistency, but note the qualitative text in
`FINAL_SECURITY_REPORT.md` for each — SEC-004 scores "High" on the matrix because
credential stuffing is a common, well-understood attack *class* (likelihood factor),
not because a specific working attack path was demonstrated against this application;
treat the matrix score as a prioritization aid, not a substitute for the finding's own
description of actual exploitability.

## Residual Risk (from `ThreatModel.md` §5, re-affirmed rather than re-derived)

These were already identified and consciously accepted for the current phase; this
audit did not find grounds to change that acceptance, only to re-confirm it was still
consistent with the code as implemented:

| Residual risk | Why accepted |
|---|---|
| No fine-grained per-org authorization (only per-user) | Single-tenant deployment model for this phase |
| No tamper-evident/append-only audit log | Timestamps + FK attribution sufficient for current threat model (no adversarial-insider assumption) |
| On-path/DNS-spoofing attacker between scanner and target | Out of scope for an application-layer control; disclosed in report boilerplate per `ThreatModel.md` |
| Heuristic (not exhaustive) SQLi/XSS detection | Explicit product framing — "indicative, not exhaustive," not a false claim of completeness |
| In-process, non-distributed rate limiting and WS ticket store | Explicit single-process deployment assumption (`docker-compose.yml`: one backend service); named as a future item requiring Redis, not a hidden gap |
