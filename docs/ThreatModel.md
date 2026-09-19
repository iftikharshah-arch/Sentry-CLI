# ThreatModel.md

**Owner:** Claude A (original), maintained by the Backend Security & Release Engineer as of v1.1.0
**Version:** 1.2.0
**Depends on:** `ARCHITECTURE.md`, `API_CONTRACTS.md`
**Methodology:** STRIDE

---

## 1. Assets

| Asset | Why it matters |
|---|---|
| Admin credentials (password hash, JWT secret key, refresh tokens) | Full account takeover if compromised |
| Scan results / findings / CVE correlations | Sensitive — reveals real vulnerabilities in real (authorized) targets; a leak is itself a security incident for whoever owns the scanned target |
| Target list | Reveals what infrastructure is being assessed — reconnaissance value to an attacker |
| CVE cache (`cves` table) | Lower sensitivity (public data), but integrity matters (must not be tampered with to hide/fabricate vulnerabilities) |
| Generated reports (PDF/JSON) | Same sensitivity as scan results, plus filesystem exposure risk if stored insecurely |
| The scanning application itself | Could be repurposed as an attack tool against unauthorized targets if scope controls are bypassed |
| External API credentials (NVD API key, if used) | Abuse/rate-limit exhaustion, potential pivot if leaked |

## 2. Trust Boundaries

```mermaid
flowchart TB
    subgraph Untrusted
        Browser[Admin Browser]
        Target[Scan Target - external host]
        External[NVD / CIRCL APIs]
    end

    subgraph Trusted["Application Trust Boundary"]
        API[FastAPI API Layer]
        SM[Scan Manager + Scanners]
        DB[(PostgreSQL)]
    end

    Browser <-->|Boundary 1: HTTPS + JWT| API
    API <--> SM
    SM <-->|Boundary 2: internal, trusted| DB
    SM -->|Boundary 3: outbound probe, target is untrusted/hostile-capable| Target
    SM <-->|Boundary 4: outbound, third-party data trusted-but-verify| External
```

- **Boundary 1** (Browser ↔ API): the primary attacker-controlled surface. Anyone who can reach the API can attempt auth bypass, injection, etc.
- **Boundary 2** (App ↔ DB): trusted internally, but SQL injection in application code would cross this boundary illegitimately — this is why parameterized queries via SQLAlchemy are mandatory everywhere, no raw string-built SQL.
- **Boundary 3** (App → Target): the target is **not trusted** — a malicious target could attempt to attack the scanner back (e.g., a crafted HTTP response designed to exploit a parsing bug, decompression bombs, extremely slow responses to cause resource exhaustion). Scanners must treat all target responses as hostile input.
- **Boundary 4** (App → NVD/CIRCL): third-party data is generally trustworthy but is still external input — must be schema-validated before being trusted/stored, and the app must handle these APIs being unavailable gracefully (cached `cves` table exists partly for this reason).

## 3. STRIDE Analysis

### Spoofing
| Threat | Mitigation |
|---|---|
| Attacker forges/guesses JWT to impersonate admin | Strong JWT secret (env var, high entropy, never committed), short access-token lifetime (15 min), signature verified on every request |
| Attacker replays a stolen refresh token | Refresh tokens stored hashed in DB, revocable, rotated on use (ADR-0004); httpOnly+Secure+SameSite cookie limits exfiltration vectors |
| Attacker spoofs the target during DNS/service detection (DNS spoofing/MITM) to feed the scanner false data | Out of scope to fully prevent (network-level attack), but findings are clearly attributed to "as observed at scan time" — reports should not be treated as infallible ground truth; documented as a residual risk (§5) |

### Tampering
| Threat | Mitigation |
|---|---|
| SQL injection in the app's own database access | SQLAlchemy parameterized queries only; no raw SQL string concatenation permitted anywhere (binding coding standard for Claude B) |
| Tampering with scan results in transit (Browser↔API) | HTTPS/TLS enforced in all non-local environments |
| Tampering with JWT payload | Signature verification (HS256/RS256 per ADR-0004 detail — Claude B chooses algorithm, must document in DECISIONS_LOG) rejects any modified token |
| A malicious target response designed to corrupt scanner parsing/state | Scanners parse target responses defensively (size limits, timeouts, schema/format validation before use); never `eval`/deserialize untrusted target content |

### Repudiation
| Threat | Mitigation |
|---|---|
| Admin denies having initiated a scan against a target | `scans.created_by` + `targets.created_by` FK to `users`, immutable `created_at` timestamps; sufficient for Phase 1's single-admin audit needs |
| No tamper-evident audit trail for destructive actions (e.g. cancel) | Acceptable residual risk for Phase 1 (single admin, no adversarial insider threat model assumed); flagged as a gap for multi-user phases (§5) |

### Information Disclosure
| Threat | Mitigation |
|---|---|
| Scan results/reports exposed to unauthorized users | All scan/report/target endpoints require valid JWT (no anonymous read access); Phase 1 has one role, so this is binary access control, not fine-grained authorization — acceptable given single-admin scope |
| Sensitive data in error responses (stack traces, internal paths) | Uniform error envelope (`API_CONTRACTS.md` §5) strictly excludes stack traces/internal detail from client-facing responses; full detail goes to server-side logs only, correlated via `request_id` |
| Secrets in source control | All secrets via environment variables only (`.env`, never committed — `.env.example` provides the template) |
| CVE/report data leaking via verbose logging | Logging standard (ARCHITECTURE.md §7) requires structured logs that never include full scan result payloads or secrets |
| Directory/sensitive-file scanner accidentally exposing discovered secrets (e.g., an exposed `.env` file's *contents*) in the findings table/report | Scanner records that a sensitive path was **found and accessible** (evidence: HTTP status + path), not the full retrieved file content, to avoid the app's own database becoming a copy of the target's leaked secrets |

### Denial of Service
| Threat | Mitigation |
|---|---|
| A malicious/misconfigured target sends huge/slow responses to exhaust scanner resources | Per-request size caps and timeouts in every scanner (SCAN_MANAGER.md §8 timeout applies at module level; individual HTTP calls within a module must also set their own connect/read timeouts) |
| Directory enumeration module used to DoS a target (many rapid requests) | Rate-limiting/concurrency cap built into `directory_scanner` (conservative default, e.g., low concurrency + delay) — a binding non-functional requirement, not just a performance tweak, since this module is the one most likely to be mistaken for an attack tool by the target's own defenses |
| Attacker submits many scan requests to exhaust app resources (backend, since Phase 1 runs scans in-process) | Rate limiting on `POST /api/v1/scans` (per-user, since Phase 1 is single-admin this mainly protects against accidental client bugs/double-submits rather than a true external attacker, given auth is required) |
| Login endpoint brute-forced | Rate limiting / lockout on `POST /api/v1/auth/login` (binding requirement for Claude B) |

### Elevation of Privilege
| Threat | Mitigation |
|---|---|
| IDOR — admin A somehow accesses another admin's scans (future multi-user risk) | Out of scope for a true threat in Phase 1 (single admin = single owner of all data), but repository-layer queries should already scope by ownership where the column exists, so multi-user enablement later doesn't require retrofitting every query (defensive-by-default per ADR-0004/§3 of PROJECT_SPECIFICATION) |
| SSRF — target field abused to make the scanner probe internal/loopback infrastructure (e.g., `127.0.0.1`, `169.254.169.254` cloud metadata endpoint, RFC1918 ranges) instead of a legitimate external target | **Binding control:** target validation (`POST /api/v1/targets`) MUST reject private/loopback/link-local/multicast/cloud-metadata IP ranges and must resolve domains and re-check the resolved IP against the same blocklist before any scanner touches it (DNS rebinding protection — re-validate at connection time, not just at submission time) |
| Command injection if any scanner shells out to OS tools (e.g., `nmap`, `dig`) with unsanitized target input | If native tools are invoked, arguments MUST be passed as an argument array (never through a shell string), and target input must already be validated (format-checked) before reaching that call — binding coding standard for any scanner implementation that shells out |
| Path traversal in report file storage/retrieval (`reports.file_path`) | File paths generated server-side only (e.g., `{scan_id}/{format}.{ext}`), never derived from unsanitized client input; report retrieval endpoint resolves by `scan_id` + `format` lookup in the DB, never by accepting a raw path from the client |

## 4. Attack Surface Summary

- Public-facing: login endpoint (brute-force target), any endpoint reachable pre-auth (should be none besides `/auth/login` and `/auth/refresh`).
- Post-auth: all `/scans`, `/targets`, `/reports`, `/dashboard` endpoints — protected by JWT, but every input (target value, pagination params, filters) must still be validated; auth is not a substitute for input validation.
- Outbound: every scanner module is an outbound network client hitting attacker-influenceable infrastructure (the target) — this is the largest and most unusual part of this app's attack surface compared to a typical CRUD app, and is why §3's Tampering/DoS mitigations for "malicious target response" exist.
- Third-party: NVD/CIRCL API responses are external input and must be schema-validated (Pydantic) before being trusted/stored in `cves`.

## 5. Residual Risks (accepted for Phase 1, documented rather than silently ignored)

- No fine-grained authorization model — acceptable only because Phase 1 is genuinely single-admin. **Must be revisited before any multi-user release** (flagged explicitly for that future ADR).
- No tamper-evident audit log (only timestamps + FKs, no append-only/signed audit trail) — acceptable for a final-year single-admin project, not acceptable if this were handling multiple organizations' data.
- DNS spoofing / on-path attacker between the scanner and the target cannot be fully prevented by the application layer — findings should be understood as "what the scanner observed," not an absolute guarantee, which should be stated in report boilerplate text (Claude B/report-generation implementation note).
- Heuristic SQLi/XSS "scanners" are detection heuristics, not exhaustive vulnerability scanners — false negatives are expected and should be disclosed in report language ("indicative, not exhaustive") to avoid over-trust in results, per `PROJECT_SPECIFICATION.md` §1's "NOT an exploitation framework" framing.

---

## 6. WebSocket Security *(new in v1.1.0)*

The live scan-progress WebSocket (`GET /api/v1/scans/{scan_id}/ws`, broadcasting via `ScanWebSocketManager`) cannot use the same bearer-JWT mechanism as the REST API — a stateless JWT can't be atomically "consumed," which the design below depends on — so it uses a separate, purpose-built mechanism (ADR-0016) rather than skipping authentication.

**Authenticated handshake.** A client must first call `POST /api/v1/scans/{scan_id}/ws-ticket`, a normal REST endpoint sitting behind the exact same `Depends(get_current_user)` as every other protected route — full JWT bearer authentication, no exception. That endpoint issues a single-use, scan-scoped ticket (`secrets.token_urlsafe(32)` — cryptographically secure, unguessable) and hands it back in the response body. The client then opens the WebSocket connection and presents that ticket as a query parameter; the connection is only accepted if the ticket is valid.

**Same authorization rules as the REST API.** The ticket is scoped to one specific `scan_id` at issuance time. Presenting a valid ticket for scan A does not grant access to scan B's progress stream — the scan ID embedded in the ticket at issuance is checked against the scan ID being connected to, not just "any valid ticket accepted."

**Session validation.** Ticket validity is checked against three conditions before the connection is accepted: the ticket must exist in the (in-process, in-memory) ticket store, must not have expired (checked via `time.monotonic()`, deliberately immune to system clock adjustments rather than wall-clock time), and must match the `scan_id` being connected to.

**Connection lifecycle.** A ticket is single-use: `ScanWebSocketTicketStore.consume()` performs a `dict.pop()` — one atomic operation under Python's single-threaded asyncio event loop model, with no `await` between the lookup and the removal — so there is no race window where two concurrent connection attempts could both succeed with the same ticket. The ticket is removed from the store on **every** consume attempt, valid or not, including a wrong-`scan_id` attempt — an attacker who has captured or guessed a ticket string gets exactly one attempt to use it against any scan ID, not unlimited retries against a single leaked ticket. Once consumed (successfully or not), the same ticket string is permanently invalid.

**Protection against unauthorized subscriptions.** `ScanWebSocketManager.broadcast()` sends progress updates only to the set of WebSocket connections registered under that specific `scan_id`; there is no mechanism for a connected client to subscribe to, or receive broadcasts for, any scan other than the one its ticket was issued for.

**Known, disclosed limitation (not hidden):** both the ticket store and the WebSocket connection manager are in-process, in-memory Python objects — correct and sufficient for Phase 1's single-process deployment (confirmed by `docker-compose.yml`: one `backend` service, no replica count), but a ticket issued by one worker process would not be recognized by another. Multi-worker/multi-replica deployment would require moving both to a shared backend (e.g. Redis) — an explicitly named future item, not a currently-hidden gap.

---

## 7. Security Headers *(new in v1.1.0)*

Implemented as pure ASGI middleware (`app/middleware/security_headers.py`), applied to every HTTP response from this API — including error responses (401/403/404/5xx), not just successful ones, and confirmed via automated test that middleware ordering places this outside the exception-handler layer so it can't be bypassed by an error path.

| Header | Value | Purpose |
|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | Forces the browser to only ever connect over HTTPS for one year, protecting against SSL-stripping downgrade attacks. Extended to subdomains. Deliberately excludes `preload` — that requires submitting the domain to browser vendors' hardcoded list, a much harder-to-reverse commitment than this middleware should make on a deployment's behalf without an explicit, informed decision. |
| `X-Content-Type-Options` | `nosniff` | Stops the browser from MIME-sniffing a response's content type away from what `Content-Type` actually declares — closes a stored-XSS-via-upload-style vector. |
| `X-Frame-Options` | `DENY` | Prevents this API's responses from being rendered inside a frame on any site, including this API's own frontend — this is a pure JSON API with no legitimate framing use case. Backed up at the CSP level by `frame-ancestors 'none'` for browsers that support it. |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Sends the full referrer URL only for same-origin requests; only the origin (no path/query) cross-origin; nothing at all on an HTTPS→HTTP downgrade. Avoids leaking a scan ID or other sensitive path/query data to a third-party site. |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()` | Explicitly disables browser features this API has no legitimate use for. Every sensitive feature is listed and disabled rather than left at the browser's default. |
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` (default) | The strongest of these headers. Default policy assumes a pure JSON API response — no legitimate reason for any content-type served by `/api/...` to load any external resource, execute a script, or be framed. |

**Deployment assumption for CSP:** the built-in interactive docs (`/docs` Swagger UI, `/redoc` ReDoc) are real, working HTML pages that load JS/CSS from a CDN (FastAPI's own default), which the strict default above would break outright. These two paths get a deliberately narrower, relaxed CSP (`default-src 'self'`, plus an explicit allowlist for the CDN they actually load from) rather than the strict default — everything else on the API keeps the strict policy. If `/docs`/`/redoc` are disabled or not exposed in a given production deployment, this relaxation is simply unused, not a live weakening of anything.

**Deployment assumption for HSTS:** sent unconditionally on every response, including over plain HTTP — browsers correctly ignore it in that case, so this is harmless when TLS hasn't been established, and is the safer default given TLS termination happens at a reverse proxy in front of this application (per `DEPLOYMENT_GUIDE.md`), which the application layer can't reliably detect on its own.

---

## 8. Risk Engine *(new in v1.1.0)*

**Server-side risk calculation, exclusively.** `scans.overall_risk_score` is computed entirely within `app/services/risk_scoring/calculator.py` (`RiskEngineService`), running inside the scan orchestrator immediately after CVE correlation and finding persistence complete, in the same database transaction. There is no code path, anywhere in the API surface, that accepts a risk score — or any input that directly determines one — from a client request. `POST`/`PUT` bodies for scans and findings never include a risk-score field; even if a client sent one, no schema or route would read it.

**CVSS usage.** Per-finding `effective_score` is the maximum of: the finding's own severity-tier proxy score, the finding's own recorded CVSS score (if a scanner module set one directly), and the CVSS score of any CVE the finding has been correlated with. This means a finding's risk contribution is never *lower* than what its severity tier alone would suggest, but can be raised by a specific, matched CVE's real-world CVSS score.

**Correlation with scan findings.** The engine operates exclusively on `Finding` and `FindingCVE` rows already persisted for that specific scan (fetched via `FindingRepository.list_all_for_scan`, scoped by `scan_id`) — it has no visibility into, and cannot be influenced by, any other scan's data, any other user's data, or anything outside that one scan's own finding set.

**Integrity requirements — why clients cannot influence risk scores:**
- The score is computed from server-persisted `Finding`/`CVE` rows, not from anything in the request that triggered the computation (`POST /api/v1/scans` takes only a `target_id`; nothing about the eventual score is client-supplied at any point in the flow).
- Findings themselves are only ever written by scanner modules running server-side during orchestration (`app/scanners/*.py`, invoked exclusively by `orchestrator.py`) — there is no API endpoint that allows a client to create, edit, or delete a `Finding` row directly.
- The score is written once, server-side, as part of the same orchestration transaction that persists the findings it's derived from — a client reading `GET /api/v1/scans/{id}` only ever observes the already-computed, already-persisted value; there is no "recompute with these parameters" endpoint that could be abused to bias the result.
- Module weighting, the confidence discount, and the Base+Volume-Adjustment formula (`RISK_SCORING.md` §§2-5) are fixed constants in server code, not configuration read from a client-reachable source.

---

## 9. Report Engine *(security section expanded in v1.1.0)*

Covers both supported formats — PDF (via WeasyPrint, `app/services/report_generation/pdf_renderer.py`) and JSON (`json_renderer.py`) — sharing one underlying data assembly step (`data_assembler.py`), so everything below applies equally to both formats unless stated otherwise.

**Report authorization.** Both `POST /api/v1/reports/{scan_id}/generate` and `GET /api/v1/reports/{scan_id}` sit behind the same `Depends(get_current_user)` as every other protected route — no anonymous or unauthenticated access to a report, in either format, under any circumstance. Consistent with Phase 1's single-admin scope (§3 Information Disclosure), there is no per-user report ownership check beyond "authenticated at all," matching how scan/target access itself is scoped in this phase.

**Report storage.** Generated report files are written to `REPORTS_STORAGE_DIR` (configurable via environment variable), under a server-generated path of the form `{scan_id}/{format}.{ext}` — never a path derived from client input (see §3 Elevation of Privilege's existing path-traversal mitigation, which this reuses rather than duplicates). **Known limitation, disclosed rather than hidden:** `REPORTS_STORAGE_DIR` defaults to `/tmp`, which is not durable storage — a container restart or scheduled `/tmp` cleanup would lose previously-generated reports (the underlying scan/finding data in Postgres is unaffected; only the rendered report *files* would need to be regenerated). Production deployments should point this at a persistent volume; see §10 Operational Security.

**Report download protection.** `GET /api/v1/reports/{scan_id}?format=...` resolves the file path server-side via a `scan_id` + `format` lookup against the database record of what was actually generated (`ReportGenerationService.get_report_path`) — it never accepts, or constructs a path from, anything in the request beyond those two already-validated values. A request for a report that hasn't been generated yet returns 404, not a filesystem error or an empty/default file.

**Sensitivity classification.** Per §1 Assets, generated reports (PDF and JSON alike) carry the *same* sensitivity classification as the scan results and findings they're rendered from — a report is a full, human/machine-readable export of that data, not a summary with reduced sensitivity. Both formats are covered by the same authorization requirement above; there is no "public" or reduced-auth report format or endpoint.

---

## 10. Active Vulnerability Checks *(new in v1.2.0)*

Beyond passive detection (service enumeration, TLS/header analysis),
`service_scanner.py` now runs a small set of non-destructive active
checks in the same spirit as the existing `sqli_scanner`/
`xss_scanner`/`open_redirect_scanner` pattern: a real protocol-level
probe, a real response, no data modification, no more read access than
the check itself needs to confirm the finding.

**Implemented — protocol-native checks:**
- **Unauthenticated Redis access** — the existing service-enumeration
  INFO probe already distinguishes this for free: an instance
  requiring auth returns a NOAUTH error, an open one returns real
  config/version data. Reported as a `critical` finding when open,
  since unauthenticated Redis commonly allows full data access and, in
  some configurations, remote code execution.
- **Anonymous FTP login** — one login attempt using the "anonymous"
  account, which FTP defines as a protocol-native public/guest
  identity (RFC 1635), not a guess against a private credential.
- **Unauthenticated MongoDB access** — a read-only `listDatabases`
  command over OP_MSG. Only succeeds if the instance was started with
  `--auth` disabled (the well-known "MongoDB apocalypse"
  misconfiguration); a protected instance returns an Unauthorized
  error instead. `SCANNER_PORT_SCAN_EXTRA_PORTS` (27017) added
  specifically so this has something to check, since MongoDB's default
  port sits outside the 1-1000 sweep.

**Deliberately NOT implemented, and why (a scope decision, not an
oversight):**
- **Credential-guessing against discovered web admin panels**
  (attempting default username/password combinations against login
  forms). This is a materially different risk category from the
  protocol-native checks above: those each use a single, standardized,
  protocol-defined mechanism (an FTP account RFC 1635 itself calls
  out as public, or a command that either requires auth or doesn't).
  Trying multiple credential pairs against an arbitrary discovered
  login form is functionally an authentication-guessing operation
  regardless of how "common" the defaults are, and deserves an
  explicit scoping decision before any implementation, not silent
  inclusion alongside genuinely non-destructive protocol checks.
- **True exploit verification** (per-CVE proof-of-concept payloads
  confirming actual exploitability, as opposed to name/version
  matching against known-vulnerable ranges). This is a real scope/
  policy change, not just an engineering task — it starts crossing
  from configuration auditing into active exploitation territory, and
  needs a real conversation about intent before any implementation.

## 11. Operational Security *(new in v1.1.0)*

**Environment variables.** All configuration is environment-variable-driven (`app/config/settings.py`, Pydantic Settings) — no secret or environment-specific value is hardcoded in source. `.env.example` documents every variable's purpose without containing a real secret value for any of them.

**Secret management.** `JWT_SECRET_KEY` has a binding production-startup guard: the application refuses to boot in production (`ENVIRONMENT=production`) if this is either the development placeholder value or shorter than 32 bytes — the minimum reasonable key size for HS256 per RFC 7518. This turns a weak or forgotten secret into an immediate, loud startup failure rather than a silently-exploitable production deployment.

**Docker deployment.** The application runs as a non-root user inside the container (`useradd`/`chown`/`USER appuser` in the `Dockerfile`) rather than as root. A `HEALTHCHECK` instruction is defined so container orchestration platforms can detect a genuinely-unhealthy process, not just a running one. The image installs the specific native system libraries WeasyPrint requires to actually render a PDF at runtime (Cairo, Pango, GdkPixbuf, libffi) — confirmed against WeasyPrint's own documentation, since these cannot be provided by `pip install` alone and their absence would only surface as a runtime crash the first time a PDF was requested, not as an install-time failure.

**Structured logging.** All application logging goes through a single structured JSON formatter (`app/core/logging.py`), correlated by `request_id` per request (`request_logging.py` middleware, implemented as pure ASGI middleware rather than `BaseHTTPMiddleware` — the latter has a documented history of cross-task/cross-event-loop issues under real concurrent load). Per the existing Information Disclosure mitigation (§3), logs never include full scan result payloads or secret values — this was verified during the release-hardening pass by searching every `extra={...}` logging call in the codebase for use of a reserved `LogRecord` attribute name or an accidentally-included secret/payload field; none were found beyond one now-fixed instance (a reserved-attribute-name bug, not a data-exposure one — see `KNOWN_ISSUES.md` history).

**Dependency auditing.** `requirements.txt` pins exact versions throughout. One dependency (`pydyf`) required an explicit sub-dependency pin (`pydyf<0.11.0`) after a real, confirmed upstream breaking change in `weasyprint`'s own dependency chain caused complete PDF-generation failure — the concrete, real-world example of why version pinning and periodic dependency auditing both matter for this specific stack, not a hypothetical concern. Recommend a periodic (at minimum, pre-release) check of `pip list --outdated` and the changelog of any dependency due for a bump, rather than blind upgrades.

**Production configuration.** `Settings.is_production` (derived from `ENVIRONMENT=production`) gates the JWT-secret-strength guard above and is the intended single switch for any future environment-conditional hardening — recommend any new production-only check be added there rather than as a scattered `if` elsewhere.

**Backup considerations.** PostgreSQL is the sole system of record for scan/finding/CVE/user data — standard `pg_dump`/continuous-archiving backup practice applies and is an infrastructure/deployment decision outside this application's own code. Generated report *files* (§9) are derivable from the database at any time by re-calling the generate endpoint, so they are not independently backup-critical the way the database itself is — but see §9's `/tmp` default storage caveat, which affects durability, not correctness, of already-generated files.

---

## Changelog

### v1.2.0
- Added §10 Active Vulnerability Checks (Redis/FTP/MongoDB non-destructive
  probes now implemented in `service_scanner.py`; admin-panel credential
  guessing and true exploit-PoC verification explicitly scoped OUT,
  documented as deliberate decisions pending further conversation, not
  gaps).
- Operational Security (previously §10) renumbered to §11; content unchanged.

### v1.1.0
- Added §6 WebSocket Security, §7 Security Headers, §8 Risk Engine, §10 Operational Security (all new).
- Expanded §9 Report Engine with report authorization, storage, download protection, and sensitivity classification detail (was previously covered only implicitly by the general Information Disclosure and path-traversal entries in §3).
- All v1.0.1 content (§1-§5) preserved verbatim — nothing removed or rewritten, only added to.
- Reflects the backend's actual current implementation as of the release-engineering pass: Risk Engine is now permanently backend-owned (previously blocked/reassigned), security headers middleware is implemented (previously blocked on BUG-018), and the WebSocket ticket flow, PDF/JSON report generation, and Docker deployment have all been reviewed against real, executed code and tests during this same pass (see `KNOWN_ISSUES.md` and `BACKEND_RELEASE_CHECKLIST.md` for what was specifically verified by execution vs. reviewed).

### v1.0.1 (prior)
- Baseline STRIDE analysis: Assets, Trust Boundaries, Spoofing/Tampering/Repudiation/Information Disclosure/DoS/Elevation of Privilege, Attack Surface Summary, Residual Risks.

---

---

**Document Control**
- Version: 1.2.0
- Depends on: `ARCHITECTURE.md`, `API_CONTRACTS.md`
- Depended on by: Claude B / Backend Security & Release Engineer (binding security requirements for implementation — SSRF guard, rate limiting, timeout/size caps, parameterized queries, argument-array subprocess calls, path handling, WebSocket ticket auth, security headers, Risk Engine integrity, report authorization/storage)
