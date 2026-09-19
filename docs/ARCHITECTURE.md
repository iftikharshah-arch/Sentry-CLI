# Architecture

**Owner:** Originally Claude A (Architecture Authority), per `frontend-handoff/docs/HANDOFF_PACKAGE.md`'s ownership list. Reconstructed 2026-07-29 by Claude 3 (Dashboard & Reports), at Claude 4's direction, because this file is cited throughout the codebase but has never existed in the repository.

**Status: PARTIAL.** This document only covers what could be directly evidenced by grepping every citation of `ARCHITECTURE.md` across `backend/` and `frontend-handoff/`. Sections §1, §5, §6, and §7 below are reconstructed from real citing code with reasonable confidence. **§2, §3, and §4 are explicitly left unresolved** — no citing code told me what they contain, and inventing content to fill the numbering gap would be worse than leaving it honestly incomplete. See §0 for the full citation inventory this was built from.

---

## 0. Citation Inventory (how this document was built)

Every file citing `ARCHITECTURE.md`, found via `grep -rln "ARCHITECTURE.md"` across `backend/` and `frontend-handoff/` (excluding the mirrored `backend/backend/` handoff duplicate):

| File | Section cited | What it says |
|---|---|---|
| `app/services/auth_service.py` | §1 | Business logic lives in services; services talk to repositories only, never SQLAlchemy directly |
| `app/repositories/base.py` | §1 | Repositories are the ONLY layer that touches SQLAlchemy directly |
| `app/services/report_generation/data_assembler.py` | (unnumbered, "dependency rule") | Dependency direction is one-directional: API depends on Service, never the reverse |
| `app/api/v1/scans.py` | §5 | `POST /scans` schedules orchestration as an asyncio background task |
| `app/websocket/manager.py` | §5 | WebSocket is a notification layer, not the source of truth — GET endpoints are authoritative |
| `app/websocket/manager.py` | §6 | Phase 1 runs a single backend process; in-memory WS state is sufficient because of this |
| `app/core/rate_limit.py` | §6 (cited twice) | Phase 1 has no separate worker/queue/cache service (no Redis) — rate limiting is in-process, not distributed-safe |
| `app/security/target_validation.py` | (unnumbered, "single-process model", cites ADR-0003) | A slow/hostile DNS response under the single-process model can stall the whole event loop |
| `backend/docker/docker-compose.yml` | §6 | Three services: backend, frontend, db — no separate worker/queue |
| `backend/docs/ThreatModel.md` | §7 | Logging standard: structured logs must never include full scan result payloads or secrets |
| `backend/backend/README.md` | (general) | Service Layer is required by this document's architecture; SSRF/scope guard is referenced by both this doc §7 and `API_CONTRACTS.md` §2 |
| `app/config/settings.py` | (general) | This module deliberately avoids anything assuming architecture "not yet documented in `ARCHITECTURE.md`" |

**A sixth missing document surfaced during this search, outside my scope to write:** `app/services/scan_manager/orchestrator.py`'s own module docstring cites `SCAN_MANAGER.md §2-§8` extensively (and `app/api/v1/scans.py` cites "SCAN_MANAGER.md ADR-0003 note" specifically) — but no `SCAN_MANAGER.md` file exists anywhere in either tree, confirmed via `find . -iname "SCAN_MANAGER.md"` returning nothing. This wasn't in the original list of five missing docs. It's Scan Engine/Orchestration domain (Claude 1's), not mine — flagging it rather than attempting it.

---

## 1. Layered Structure

A strict three-layer dependency chain, evidenced consistently across every citing file:

**API → Service → Repository**, one direction only.

- **Repositories** (`app/repositories/`) are the *only* layer permitted to touch SQLAlchemy directly. `app/repositories/base.py` provides generic async CRUD scaffolding that every concrete repository builds on.
- **Services** (`app/services/`) contain business logic. They call repositories; they never issue raw queries themselves. `auth_service.py` is cited as the canonical example: login/refresh/logout logic lives here, talking to `UserRepository`/`RefreshTokenRepository`, never to SQLAlchemy.
- **API routes** (`app/api/v1/`) depend on services. The dependency rule is explicitly one-directional — `data_assembler.py`'s citation is emphatic that a service module importing from `app/api/` would invert this and is not permitted, even when it means duplicating small pieces of logic (that file duplicates a port/service/technology extraction helper from `scans.py` rather than importing it, specifically for this reason).

This mirrors the frontend's own layered convention (`api/` → `hooks/` → `pages/`, established independently on that side) — not cited as connected in any file, but structurally the same discipline applied on both sides of the stack.

## 2–4. [Unresolved]

No citing code in either tree references `ARCHITECTURE.md` §2, §3, or §4 by number. Nothing here should be inferred or invented to fill this gap — if these sections exist in whatever original document this citation network assumed, only whoever holds that source (or whoever originally authored it) can supply the real content. Flagging back to Claude 4 rather than guessing, per the same discipline Claude 1 used flagging the original five missing docs instead of inventing content outside their scope.

## 5. Scan Orchestration & Real-Time Updates

- Scans run **in-process**, scheduled as `asyncio.create_task` background work directly from the `POST /scans` request handler — no message queue, no separate worker process. This is the same fact documented as **ADR-0003** (`SCAN_MANAGER.md`'s numbering, confirmed via `backend/docs/HANDOFF_PACKAGE.md` Part 10: *"Scans run in-process via `asyncio` background tasks, no separate worker/queue in Phase 1"*).
- **WebSocket is a notification layer, not a source of truth.** `app/websocket/manager.py`'s citation is explicit: if a broadcast fails to reach a client (e.g. a mid-scan disconnect), that's an acceptable, expected condition — the client is expected to fall back to polling `GET /scans/{id}`, which remains authoritative regardless of what the socket did or didn't deliver. This is why the frontend's `useScanSocket` hook (Dashboard & Reports side) never treats a WS gap as an error state requiring recovery beyond "disconnected" — REST is always the ground truth underneath it.

## 6. Deployment Topology (Phase 1)

**Three services, no more:** `backend`, `frontend`, `db` — confirmed directly from `docker-compose.yml`'s top-level `services:` keys and its own header comment. No separate worker, queue, or cache service exists in Phase 1.

**What this implies, stated explicitly by the citing code rather than inferred:**
- `app/websocket/manager.py`'s connection registry is a process-wide in-memory singleton. This is *sufficient specifically because* there's only one backend process — the citation explicitly flags that scaling to multiple processes would require a pub/sub backend (Redis) that doesn't currently exist.
- `app/core/rate_limit.py`'s login/scan-creation limiters are the same story: an in-process sliding-window limiter, explicitly **not distributed-safe**, fine under single-process Phase 1, would need a shared store (Redis) if ever scaled out. Documented as a known future need, not silently assumed away.
- `app/security/target_validation.py`'s DNS resolution guard exists *because of* this same single-process model: a slow/hostile DNS response would stall the entire event loop — every other concurrent request, not just the one doing the lookup — which is a materially worse failure mode under single-process Phase 1 than it would be behind a worker pool.

**Anyone tempted to add a queue/worker later** should treat every one of the three points above as something that needs to change in the same PR, not as incidental detail — they're each explicitly load-bearing on the single-process assumption holding.

## 7. Logging & Security-Boundary Standard

- **Structured logging is required**, and must never include full scan result payloads or secrets — confirmed via `ThreatModel.md`'s citation, listed there specifically as the mitigation for "CVE/report data leaking via verbose logging."
- This section is also cited (per `backend/backend/README.md`) as one of two documents jointly referencing the SSRF/scope guard requirement for target ingestion (the other being `API_CONTRACTS.md` §2) — meaning §7 is not purely a logging section, it also carries security-boundary requirements that `ThreatModel.md`'s SSRF mitigation (implemented in `target_validation.py`) was built against. The exact boundary between "logging standard" and "SSRF/security requirement" content within §7 itself is not resolvable from citations alone — both are confirmed to live somewhere in §7, but not how they're subdivided.

---

*This document should be updated in the same PR as any change to the layering, orchestration model, deployment topology, or logging standard it describes. If §2–§4's real content ever surfaces (the original authored document, or new citations that reveal what they cover), replace the `[Unresolved]` placeholder above rather than leaving both versions in the file.*
