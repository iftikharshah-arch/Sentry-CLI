# CLAUDE5_BACKEND_DIRECTORY_CONSOLIDATION.md

**Context:** `backend/backend/` (a nested duplicate of the whole backend tree, confirmed byte-identical to `backend/app/` at the very start of this review process) had silently diverged over the course of many handoffs — it never received any of the RBAC integration, the new scanner modules, or anything else from this review process, because nothing in this process ever touched it. A separate document raised this as a blocker; its central claim (that `backend/backend/` was "the tree actually deployed") did not hold up under direct verification, but the underlying divergence was real and worth fixing regardless. This document records the actual fix.

## What was verified before making any change

- `backend/backend/app/` was directly confirmed to be missing `roles.py`, all RBAC wiring in `scans.py`, and all three new scanner modules; its `registry.py` showed 13 modules vs. 16 in `backend/app/`.
- No CI/CD workflow, `Procfile`, `render.yaml`, `fly.toml`, or other deploy config anywhere in the repo references `backend/backend`.
- `backend/backend/` had no `database/` directory at all (no `alembic.ini`, no migrations) — structurally incapable of satisfying the compose service's own startup command (`alembic upgrade head && ...`).
- `backend/backend/README.md` self-described as "Sprint 1.5 (Backend Foundation) — infrastructure only. No business logic, no scanner code" — a historical checkpoint snapshot, not a maintained deployment target.
- Conclusion: `backend/backend/` was a stale, orphaned artifact, not a secretly-live parallel deployment. `backend/app/` was and remains the complete, actively-maintained tree.

## What was also found broken, independent of the duplication

`backend/docker/docker-compose.yml`'s `backend.build.context` was `./backend`. Compose resolves `build.context` relative to the compose file's own location, so this pointed at `backend/docker/backend/` — a path that never existed regardless of which duplicate survived. This would have failed the first time anyone actually ran `docker compose up` against this file, entirely separately from the directory-divergence issue.

Additionally: once the build context correctly points at `backend/` (where `alembic.ini` lives at `database/alembic.ini`, not at the tree root), a bare `alembic upgrade head` in the compose command would fail — Alembic's CLI only looks for `alembic.ini` in the current directory unless told otherwise via `-c`. And `alembic.ini`'s own `script_location = .` was CWD-relative, not ini-relative, which happened to work only because alembic had always previously been run with `database/` as the working directory (never actually true in this compose file, but true of ad hoc local usage) — the compose command runs from `/app` (the container's `WORKDIR`), where a bare `.` would resolve to `/app` itself, not `/app/database`.

## The fix, as one combined change

1. Moved `backend/backend/Dockerfile` → `backend/Dockerfile` (sibling of `app/`, `database/`, `requirements.txt`). Also relocated `backend/backend/.dockerignore` and `backend/backend/pyproject.toml` to the same place — both had real, non-duplicated content (build hygiene rules; ruff config + project metadata) that would have silently vanished along with the rest of `backend/backend/` otherwise. `backend/backend/README.md` was deliberately **not** preserved — it described a state of the project (pre-scanners, pre-API-routes) actively contradicted by everything else in the tree, and would have been misleading if kept.
2. Fixed `docker-compose.yml`: `context: ./backend` → `context: ..` (correctly resolves to `backend/` from `backend/docker/`'s own location), and the `command:`'s `alembic upgrade head` → `alembic -c database/alembic.ini upgrade head` (explicit config path, since it's no longer at the tree root once the build context is `backend/`).
3. Fixed `database/alembic.ini`: `script_location = .` → `script_location = %(here)s` (Alembic 1.9+; this project pins `1.13.3`, confirmed compatible) — resolves relative to the ini file's own directory (`database/`) regardless of the invoking process's working directory. `prepend_sys_path` was deliberately left as CWD-relative (`.`, not `%(here)s`): the container's working directory is `/app`, where the `app` package lives, and `env.py`'s `import app.models` / `from app.config.settings import get_settings` need `/app` on `sys.path`, not `database/`.
4. Deleted `backend/backend/` entirely.

Traced end-to-end after the fix: build context `backend/` → `COPY . .` places `alembic.ini` at `/app/database/alembic.ini` → compose command's `-c database/alembic.ini` finds it from `WORKDIR /app` → `script_location = %(here)s` resolves to `/app/database/` (finds `env.py`, `versions/`) → `prepend_sys_path = .` resolves to `/app` (finds the `app` package). Consistent at every step.

## Not in scope, flagged for awareness only

`backend/configuration/` has its own `.dockerignore`, `.env`, `.env.test`, `.env.example` — a third `.dockerignore` in the repo, unrelated to the build-context bug fixed here. Not touched; worth a separate look.

## Verification performed vs. not performed

Every file touched was reviewed by direct inspection (Dockerfile's COPY paths, exact compose YAML, exact alembic.ini content) rather than assumed. `python3 -m py_compile` was re-run across the entire consolidated tree after deletion — clean. **Not verified**: actually running `docker compose build`/`up` — no `docker` binary in this sandbox (consistent with `docker-compose.yml`'s own existing header comment noting this same limitation from an earlier pass). This reasoning was checked by tracing the actual path resolution rules (Compose's build-context-relative-to-compose-file behavior, Alembic's CLI config-file lookup, `%(here)s` vs. CWD-relative semantics) against the exact file contents, not by assumption -- but a real `docker compose up` run against a real Docker daemon is still the next real check before trusting this in production.
