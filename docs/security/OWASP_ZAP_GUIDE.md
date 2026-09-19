# OWASP ZAP Guide — Web-Based Vulnerability Scanner Backend

Owner: Claude D — Security Audit. Companion to `BURP_SUITE_GUIDE.md` — use ZAP for the
automated/scripted passes below; use Burp's guide for the manual, logic-driven tests
(IDOR, RBAC, the DNS-rebinding SSRF test) that a generic active scan won't catch on its
own. Like the Burp guide, this was written from static code review — every step here
is a recommendation for whoever runs it live, not a report of results already obtained.

## 1. Setup

1. Run the backend against a disposable Postgres instance, seeded via `app/db/seed.py` (creates the initial `super_admin` — check `docs/INSTALLATION_GUIDE.md` for the exact seed credentials/flow rather than guessing).
2. Import the OpenAPI schema directly: ZAP's "Import an OpenAPI Definition" against `http://localhost:8000/openapi.json` — this app's `/docs` and `/redoc` are FastAPI defaults, so the schema is complete and accurate for every router registered in `main.py`.
3. **Authenticate ZAP's scanner, don't scan unauthenticated only.** Most of this app's surface (everything except `/auth/login`, `/auth/refresh`, `/health`) requires a bearer token. Configure ZAP's "Authentication" method as a scripted script (login via `/auth/login`, extract `access_token` from the JSON body) or, more simply, set a manual "Replacer" rule to inject a fresh `Authorization: Bearer <token>` header — access tokens expire in 15 minutes, so a long automated scan needs either token refresh scripting or a re-auth step, otherwise ZAP will silently downgrade to testing only the unauthenticated 401 response for most of the run.
4. **Exclude the outbound scanner-target surface from ZAP's own active scan.** This backend's job is *itself* to make outbound requests to whatever target is submitted — do not let ZAP's spider/active-scan wander into treating `POST /api/v1/targets`'s `value` field as a normal input fuzzing target that gets submitted with real hostnames; that would trigger real outbound scans against ZAP's own fuzz payloads (which may resolve to arbitrary/unintended hosts). Scope ZAP's active scan to the API's own request/response behavior; use the Burp guide's §4 for the actual SSRF-guard testing, which needs the specific known-bad values (loopback, metadata IP, RFC1918) rather than generic fuzz strings.

## 2. Automated Passive Scan (Safe to Run First, No Active Payloads)

Run ZAP's Passive Scanner across the full authenticated crawl. Prioritize alerts in these categories, cross-referenced against what static review already confirmed so you know which alerts are expected-negative (already mitigated) vs. genuinely new:

- **Missing security headers** — should come back clean; this app sets all of HSTS/`X-Content-Type-Options`/`X-Frame-Options`/`Referrer-Policy`/`Permissions-Policy`/CSP on every response (`middleware/security_headers.py`). Any alert here on a route (not `/docs`/`/redoc`, which intentionally use a relaxed CSP) is a **genuine new finding**, not a false positive — investigate immediately, don't dismiss it as a known gap.
- **Cookie security (`HttpOnly`/`Secure`/`SameSite`)** — should come back clean for the `refresh_token` cookie specifically; there is no other cookie set by this API.
- **Information disclosure in error messages** — should come back clean given `core/error_handlers.py`'s uniform envelope; a ZAP alert showing a stack trace or SQL fragment in a response body would mean either `DEBUG=true` was left on (check `ENVIRONMENT`/`DEBUG` env vars in the test deployment before assuming it's a code bug) or a genuinely new unhandled path.
- **CORS misconfiguration** — should come back clean for a properly configured test deployment (`CORS_ALLOWED_ORIGINS` should be the exact frontend origin, not `*`); if this deployment is intentionally using `*` for convenience during testing, expect this alert and don't file it as a novel finding — it's a test-environment config choice, not a code defect (production startup explicitly refuses to boot with `*`, per `config/settings.py`).

## 3. Active Scan — Injection Policies

Enable ZAP's SQL Injection, and generic input-validation rule sets. Run against every parameterized route (`/scans`, `/targets`, `/reports`, `/dashboard` — all list/filter endpoints with query params, and every request-body field in POST/PUT routes per the OpenAPI import).

- Expected result given SQLAlchemy's parameterized-query-only design: no true-positive SQLi alerts. Any alert ZAP flags as **Medium or higher confidence** here should be manually re-verified with a single crafted request in Burp Repeater before being trusted — ZAP's injection heuristics do produce false positives against apps with generic validation-error responses (this app's uniform 422 envelope can look, to a heuristic scanner, like an injection-triggered error even when it's just normal Pydantic validation rejecting a malformed value).
- **XSS active scan:** this is a JSON API (`Content-Type: application/json` on every response per the CSP's `default-src 'none'` design) — reflected/stored XSS in the *backend's own responses* is not a meaningful category here (nothing renders HTML). Point ZAP's XSS rules at the report-generation flow specifically instead: does any client-influenced string (scan target value, finding descriptions the scanners themselves wrote) end up unescaped in the generated **PDF** report's HTML template (`app/services/report_generation/templates/report.html`, rendered via WeasyPrint)? This is the one place this backend does render HTML server-side. A manual check (submit a target value or trigger a finding containing `<script>`-like content where the scanner's own output allows it, then inspect the generated PDF/its intermediate HTML) is more reliable here than ZAP's browser-XSS rules, which assume a browser-rendered response.

## 4. Active Scan — Auth & Session Policies

- Enable ZAP's "Session Fixation" and "Cookie Not Marked HttpOnly/Secure" rules against the login/refresh flow specifically.
- Use ZAP's "Forced Browse" (with a wordlist seeded from `API_CONTRACTS.md`'s route list, not a generic wordlist — this API has no filesystem/static content to discover, so a generic directory wordlist mostly wastes scan time here) to confirm no route is reachable without the `Authorization` header that the OpenAPI schema says it requires.

## 5. Rate Limiting — Not a Standard ZAP Rule, Script It

ZAP's built-in rules don't have a dedicated "rate limit" check. Use ZAP's Scripting tab (or Fuzzer, `Payloads > Numberrange` for a fixed count) to send exactly `LOGIN_RATE_LIMIT_ATTEMPTS + 1` requests to `/auth/login` in rapid succession and confirm the last one is a 429. Repeat for `/auth/change-password` with `CHANGE_PASSWORD_RATE_LIMIT_ATTEMPTS + 1` — **this is the live verification SEC-001's fix specifically needs** (see `BURP_SUITE_GUIDE.md` §2, same test, either tool works — pick whichever this tester already has open).

## 6. Report

Export ZAP's alert report and cross-reference every Medium+ finding against `FINAL_SECURITY_REPORT.md` §2 (Verified) and §3 (Findings) before filing anything as new — the goal of this live pass is to **confirm or refute** what static review already concluded, and to catch the handful of things (SSRF DNS-rebinding timing, WebSocket race conditions, live rate-limit behavior, live header presence on error paths) that genuinely can't be confirmed without execution. A ZAP alert that duplicates an already-tracked, already-mitigated item (e.g. flagging the relaxed CSP on `/docs`) is expected noise, not a new finding — note it as "confirmed, already tracked" rather than re-opening it.
