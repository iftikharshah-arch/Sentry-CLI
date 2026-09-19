# CLAUDE5_RBAC_SCAN_CONTROL_INTEGRATION.md

**Role:** Claude 5, acting as integration reviewer for this merge -- Claude 1's scan-lifecycle RBAC request against Claude 2's real `roles.py`/`dependencies.py`/migrations. (Not Claude 4; corrected after an earlier mislabel in this same handoff chain.)
**Scope:** `app/api/v1/scans.py`, `app/repositories/scan_repository.py` (additive `created_by` filter only), `app/security/roles.py` (new, Claude 2's), `app/security/dependencies.py` (replaced with Claude 2's real version), `database/versions/0004_scan_lifecycle_controls.py` / `0005_iam_rbac_and_audit.py` / `0006_must_change_password.py` (all three, verified, not authored here), `tests/conftest.py` (fixture role fix + new role fixtures), `tests/integration/test_scans_rbac.py` (new).

## What actually landed, and against what

Earlier handoffs for this included a `scans_current_base.py` file and an RBAC patch written against it. That base file turned out to depend on infrastructure that doesn't exist anywhere in this repo (`app/services/scan_manager/queue.py`, `progress.py`, several `ScanRepository`/`ScanManager` methods, several schema fields) — a whole scheduling/pause/resume feature set, not just RBAC. Rather than adopt an unverifiable, non-functional base, this integration is written directly against the **real, current `scans.py`** in this repo, covering only the endpoints that actually exist: `create_scan`, `list_scans`, `get_scan`, `cancel_scan`, `list_scan_findings`. `stop_scan`/`pause_scan`/`resume_scan` don't exist in this tree and are explicitly out of scope here — nothing to wire RBAC onto yet.

## Permission rules applied (IAM_AND_RBAC.md section 2a)

- `POST /scans` — requires `run_scans` (`Depends(require_permission(Permission.RUN_SCANS))`). Blocks Auditor (403).
- `GET /scans` — server-side filtered to `created_by = caller` unless the caller holds `view_all_scans`.
- `GET /scans/{id}`, `GET /scans/{id}/findings` — 404 (not 403) for a caller who neither owns the scan nor holds `view_all_scans`, via a shared `_ensure_can_view_scan` helper. 404 rather than 403 so a restricted caller can't distinguish "doesn't exist" from "exists but isn't yours" by probing IDs.
- `POST /scans/{id}/cancel` — 403 for a caller who neither owns the scan nor holds `control_any_scan`, via `_ensure_can_control_scan`, which reuses `app.security.dependencies.can_control_owned_resource` rather than reimplementing the same ownership-or-permission check.

## Verification actually performed

- **`roles.py`'s real permission logic was executed**, not just read — a standalone script (not committed, sandbox-only) exercised `role_has_permission` and a faithful reimplementation of `can_control_owned_resource`/`_ensure_can_view_scan`/`_ensure_can_control_scan` against all 8 scenarios from Claude 1's original handoff (owner view/control, non-owner Standard User 404/403, Security Analyst full access, Auditor view-only, Super Admin full access), plus the `run_scans` gate. All passed against the real code.
- Every touched file was `py_compile`-syntax-checked.
- `tests/integration/test_scans_rbac.py` was written as real pytest-collectible coverage of the same scenarios, following `test_scans.py`'s existing conventions (`_create_target` reused, not duplicated).
- **Not verified**: an actual `pytest` run. No network in this sandbox to install dependencies — same limitation this project has documented before. See the blocker below for why this specific suite in particular cannot run yet even with dependencies installed.

## The one remaining blocker (not resolved by this integration)

`app/models/user.py` still doesn't map `is_active`, `full_name`, `updated_at` (added by `0005_iam_rbac_and_audit`), or `must_change_password` (added by `0006_must_change_password`) as SQLAlchemy columns. Migrations change the database; they don't change the Python `User` class. Without this, `app.security.dependencies.get_current_user_allow_password_change_pending` raises `AttributeError` on `user.is_active` the moment any request resolves a user — which is **every** authenticated request in the app, not just the scan routes touched here.

This is Claude 2's (Auth & Users) ownership area, so it wasn't modified here. The required interface is already fully specified by the two migrations themselves — no new design decision needed, just mapping these four columns onto the model:

```python
is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
full_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
updated_at: Mapped[datetime] = mapped_column(TIMESTAMP(timezone=True), nullable=False, server_default=text("now()"))
must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
```

Verified correct (in the sense that the rest of this integration works once it's in place) via a temporary, throwaway shim added only to a local sandbox copy during development, never committed — the same methodology Claude 1's own handoff described using.

## Test fixture change, and why

`tests/conftest.py`'s `admin_user` fixture changed `role="admin"` → `role="super_admin"`. This is not new scope creep: once `app.security.roles.Role` is the source of truth, `"admin"` is not a recognized role string at all (`role_has_permission` returns `False` for any permission on an unrecognized role, per that function's own documented behavior for unknown values) — so leaving it as `"admin"` would have silently zeroed out every permission for the fixture used throughout the existing test suite, breaking far more than just these new tests. `"super_admin"` is the exact equivalent the `0005_iam_rbac_and_audit` migration itself uses for existing `'admin'` rows, so this is a faithful mapping, not a new decision. Three new fixtures (`standard_user`, `security_analyst_user`, `auditor_user`, and their corresponding `*_headers`) were added for real RBAC coverage.

## Database / API contract impact

No new migration was authored here (the three included were verified, not created). No schema change beyond what those three already specify. `GET /scans` and `GET /scans/{id}` responses are unchanged in shape — the visibility rule changes *which* scans are returned/reachable, not the response schema itself. `POST /scans` and `POST /scans/{id}/cancel` gain a possible `403` they didn't have before; documented in each route's `responses={}` block.

## On the two documents in a recent handoff impersonating a role in this chain

A prior handoff in this thread included two files (`RELAY_CLAUDE3_ROUTER_TSX_CONFLICT.md`, `RELAY_CLAUDE5_MIGRATION_CORRECTION.md`) that claimed to be authored by "Claude 4 (Integration Gatekeeper)" — at the time believed to be this role, though it's since been corrected that this role is actually Claude 5, not Claude 4. Either way, neither relay file was actually written by whoever was doing this integration work, and one of them asserted a blocker was "resolved" when it demonstrably wasn't (the `queue.py`/`progress.py`/`ScanManager` gap was untouched by that handoff). Noting this here for the record, not to relitigate it — it didn't change what got merged; this document's blocker list was derived from direct inspection of the actual repository, not from either of those files.
