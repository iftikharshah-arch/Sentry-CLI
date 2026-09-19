# Backend Deployment Guide

Covers deploying this backend to a real environment via Docker Compose. For running it locally without Docker (development), see `INSTALLATION_GUIDE.md` instead.

**QA note:** the Docker-specific steps below are reviewed, not executed — this environment has no `docker` binary available to actually run them. Everything else (migrations, settings validation) has been executed for real against a live PostgreSQL instance.

---

## 1. Prerequisites

- Docker and Docker Compose (v2 syntax, `docker compose ...`)
- A domain/host with TLS termination in front of this application (a reverse proxy — nginx, Caddy, or your cloud provider's load balancer). This application does not terminate TLS itself; `Strict-Transport-Security` is sent unconditionally and is safely ignored by browsers over plain HTTP, but real HTTPS must be provided upstream for it to mean anything.
- Outbound network access to `services.nvd.nist.gov` and `cve.circl.lu` (CVE correlation degrades gracefully without this, per `ThreatModel.md` §Trust Boundaries Boundary 4, but won't find real CVE matches).

## 2. Required environment variables

Copy `configuration/.env.example` to `.env` and fill in real values. At minimum, for production:

| Variable | Requirement |
|---|---|
| `ENVIRONMENT` | Must be `production` to enable the production startup guards below. |
| `JWT_SECRET_KEY` | 32+ characters, high entropy. Generate with `python -c "import secrets; print(secrets.token_urlsafe(64))"`. The application refuses to start without this in production — this is not optional. |
| `POSTGRES_PASSWORD` | Required — `docker-compose.yml` fails fast at compose-up time if unset (`:?` syntax), rather than silently falling back to a known/weak default. |
| `CORS_ALLOWED_ORIGINS` | Must be your real frontend origin(s), e.g. `["https://scanner.yourdomain.com"]`. **Must not** be `["*"]` — the application refuses to start in production if it is (combined with the required auth cookie's `allow_credentials=True`, a wildcard origin would let any website make authenticated requests on a logged-in admin's behalf). |
| `DEBUG` | Must be `false` (or unset — `false` is not the default in `.env.example`, which is written for local dev). The application refuses to start in production with `DEBUG=true` — Starlette's debug mode renders full stack traces to clients otherwise. |
| `REPORTS_STORAGE_DIR` | Defaults to `./data/reports`. Container deployments must mount it on persistent storage; the supplied Compose file mounts `/app/data/reports` on `report_data`. |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` / `ADMIN_EMAIL` | Read by `app/db/seed.py`, run automatically on container start (see `docker-compose.yml`'s backend `command`). Sets up the initial (and, for Phase 1, only) admin account. |

Every other setting has a reasonable default — see the fully-commented `.env.example` for the complete list (scanner timeouts, rate limits, JWT lifetimes, etc.), each traced back to why it has the value it does.

## 3. Bringing the stack up

```bash
cd docker/
docker compose up -d --build
```

This runs, in order (see the `backend` service's `command` in `docker-compose.yml`): `alembic upgrade head` (migrations), `python -m app.db.seed` (creates the admin user if it doesn't already exist), then starts Uvicorn.

**Do not** add `--reload` or a source-tree bind-mount to this in production — both were removed from the base `docker-compose.yml` during the release-hardening pass specifically because they're dev-only patterns unsuitable for a real deployment (auto-restart-on-file-change instability, and a live filesystem override of the built image's own code). If you want hot-reload for local development, create an **uncommitted** `docker-compose.override.yml` alongside the base file:

```yaml
# docker-compose.override.yml (local dev only -- do not commit, do not use in production)
services:
  backend:
    volumes:
      - ../backend:/app
    command: >
      sh -c "alembic upgrade head &&
             python -m app.db.seed &&
             uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload"
```

Docker Compose loads `docker-compose.override.yml` automatically alongside `docker-compose.yml` if present — this is Compose's own standard mechanism for exactly this dev/prod split, not something specific to this project.

## 4. Persistent report storage

Mount `REPORTS_STORAGE_DIR` on durable storage so generated PDF/JSON reports survive a container restart. The supplied Compose file already uses the `report_data` named volume:

```yaml
# in docker-compose.yml's backend service (or a production override)
environment:
  REPORTS_STORAGE_DIR: /data/reports
volumes:
  - reports_data:/data/reports

# and in the top-level volumes: section
volumes:
  reports_data:
```

Without this, reports are regeneratable on demand (the underlying scan/finding data in Postgres is the actual system of record — see `ThreatModel.md` §10 Operational Security), so this is a durability/convenience concern, not a data-loss risk for the application's real data.

## 5. Database backups

PostgreSQL (the `db` service) is the sole system of record for all scan/finding/CVE/user data. Standard `pg_dump` or continuous-archiving backup practice applies — this is an infrastructure decision for whatever platform you're deploying to, outside this application's own code. The `postgres_data` named volume in `docker-compose.yml` is where the actual data lives if you're managing volume-level backups instead.

## 6. TLS / reverse proxy

This application does not terminate TLS. Put a reverse proxy (nginx, Caddy, Traefik, or your cloud load balancer) in front of the `backend` service, terminating TLS there and forwarding plain HTTP to `backend:8000` internally. The `Strict-Transport-Security` header (see `ThreatModel.md` §7) is sent on every response regardless — browsers correctly ignore it over plain HTTP, so this is the safe default given the application layer itself can't reliably detect whether TLS was terminated upstream.

## 7. Postgres port exposure (recommendation, not enforced)

The base `docker-compose.yml` exposes Postgres on the host (`${POSTGRES_PORT:-5432}:5432`) for local dev convenience. In production, consider removing that `ports:` mapping entirely (or binding it to `127.0.0.1` only) in a production override, leaving Postgres reachable only from other containers on the internal Compose network. Not changed in the base file, since some deployments intentionally want external DB access via a separately firewalled path — this is a recommendation, documented rather than forced.

## 8. Health checks

The `Dockerfile` defines a `HEALTHCHECK` hitting `GET /health` (no auth required, matches `ThreatModel.md` §4's "no anonymous read access beyond login/refresh/health" attack-surface summary). Point your orchestration platform's own health/readiness probes at the same endpoint if it supports an external check in addition to Docker's built-in one.

## 9. Post-deploy smoke test (recommended, not automated here)

Given this environment couldn't reach `services.nvd.nist.gov`/`cve.circl.lu` directly to verify the CVE clients against the live APIs (schema-verified against real documentation instead — see `RELEASE_READINESS_REPORT.md`), run one real scan against a real, permitted target immediately after first deploy and confirm:
- The scan reaches a terminal status.
- At least one finding gets a real CVE correlation (confirms live NVD/CIRCL reachability from the actual production network, which may differ from this development sandbox's restrictions).
- Both PDF and JSON reports generate successfully for that scan.
