# Security Hardening Report

Date: 2026-08-27

## Scope

This pass reviewed the authentication and token flows, API object authorization,
scanner network transports, secret handling, production configuration, dependency
vulnerabilities, container posture, and Linux/Kali installation. Testing used local
fixtures and the local test database only; no third-party system was scanned.

This is a focused source review and penetration-style test pass, not a mathematical
proof that every executable path is vulnerability-free.

## Security issues corrected

- Enforced tenant ownership for targets, scans, assets, and schedules, with explicit
  privileged permissions for cross-tenant analyst operations.
- Changed target uniqueness from global to per-owner and added Alembic migration
  `0019_multitenant_targets.py`.
- Prevented scheduled jobs from bypassing current user state, permissions, asset
  ownership, archive state, or target ownership.
- Hardened SSRF protection against mixed DNS answers, IPv6, link-local metadata
  addresses, redirects, environment proxies, and DNS rebinding at connection time.
- Disabled cross-origin redirect following and added strict response-body caps.
- Applied URL validation to scanners that used direct HTTP calls and pinned SMTP
  relay probes to the validated address.
- Redacted secrets from persisted raw scan data, findings, evidence, response
  headers, and console-email logging.
- Locked refresh/account-token rows during consumption and replaced security-path
  assertions with runtime checks that remain active under `python -O`.
- Bounded the in-process rate-limit key map and normalized username rate-limit keys.
- Disabled production API documentation/OpenAPI and made metrics opt-in.
- Required one Uvicorn worker until rate limiting, WebSocket tickets, and scheduler
  coordination use shared storage.
- Required real SMTP delivery in production so account-action links are not logged.
- Bound database, backend, and frontend Compose ports to loopback by default; made
  the backend filesystem read-only; dropped Linux capabilities; enabled
  `no-new-privileges`; and constrained `/tmp`.
- Updated vulnerable dependency pins. The final dependency audit reported no known
  vulnerabilities.
- Restored `vulnscan modules` as a compatibility alias for `list-modules` and pinned
  compatible Typer/Click versions through the declared CLI extra.

## Verification performed

- Python compilation: `app` and `tests` passed.
- Dependency audit: no known vulnerabilities in `requirements.txt`.
- Bandit high-severity scan: no high-severity findings.
- SSRF/HTTP transport, target validation, HTTP method, and XXE focused tests:
  31 passed after correcting one XXE evidence-priority defect; the XXE suite then
  passed 9/9.
- Settings tests: 11 passed.
- PDF fallback test: passed.
- New tenant-isolation tests for targets, assets, schedules, and scans passed
  individually against local PostgreSQL.
- Alembic reports `0019_multitenant_targets` as the single head.
- `docker compose config --quiet` passed with required production variables.
- CLI `modules`, `profiles`, and `doctor --json` smoke checks passed. Doctor reported
  only the expected warning for an absent optional NVD API key.

## Verification limitations and residual risks

- A Linux image build could not run because the local Docker Desktop Linux daemon
  was unavailable. Build the image and run health, migration, login/RBAC, scan, and
  PDF smoke tests on Kali before release.
- Rate limiting, WebSocket tickets, and some runtime coordination remain process-local.
  Production therefore deliberately refuses `UVICORN_WORKERS` other than `1`.
  Use Redis or another shared atomic store before horizontal scaling.
- Scanner safety depends on all future network code using the shared validated
  transport. Treat new uses of raw sockets, `httpx`, `requests`, SMTP, FTP, or DNS as
  security-sensitive review points.
- The connection-time DNS pinning uses an internal interface of the pinned
  `httpx==0.27.2`/httpcore transport. Re-run the transport security tests before any
  httpx upgrade.
- Deployment must supply strong unique secrets, SMTP configuration, an HTTPS reverse
  proxy, exact CORS origins, and database backups. Do not expose Uvicorn or PostgreSQL
  directly to an untrusted network.

See `docs/SECURITY_DEPLOYMENT_KALI.md` for the deployment procedure.
