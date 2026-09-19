# IAM & RBAC

Owner: Claude 2 (Authentication & Users). Binding contract for role names, the
permission matrix, user-management API shapes, and audit log semantics --
any change to these must update this doc in the same change (project rule:
"Document every API/database change").

This document did not exist before this pass. `API_CONTRACTS.md`,
`DATABASE_SCHEMA.md`, and `ARCHITECTURE.md` are referenced throughout this
codebase's comments as authoritative sources but are **not present in this
repository** -- see `FULL_PROJECT_STATUS_REPORT.md`. Where this doc needs to
assert something those files would normally own (e.g. the general pagination
envelope, the commit-in-service-layer convention), it says so explicitly
rather than silently inventing a contradictory convention.

---

## 1. Roles

Defined in `app/security/roles.py` (`Role` enum), stored as plain text on
`users.role`, constrained by a DB-level `CHECK` (migration
`0004_iam_rbac_and_audit`), matching this schema's existing convention of not
using native Postgres enum types.

| Role | Value |
|---|---|
| Super Admin | `super_admin` |
| Security Analyst | `security_analyst` |
| Auditor | `auditor` |
| Standard User | `standard_user` |

`standard_user` is the column's default -- an account is only ever
admin-equivalent because someone explicitly assigned that role, never by
omission.

## 2. Permissions

Never stored -- derived from role at request time via `ROLE_PERMISSIONS` in
`app/security/roles.py`, so adding a permission to a role is a code change,
not a migration.

| Permission | Super Admin | Security Analyst | Auditor | Standard User |
|---|:---:|:---:|:---:|:---:|
| `manage_users` | ✅ | | | |
| `access_admin_settings` | ✅ | | | |
| `view_audit_log` | ✅ | | ✅ | |
| `run_scans` | ✅ | ✅ | | ✅ |
| `view_own_scans` | ✅ | ✅ | | ✅ |
| `view_all_scans` | ✅ | ✅ | ✅ | |
| `control_any_scan` | ✅ | ✅ | | |
| `download_own_reports` | ✅ | ✅ | | ✅ |
| `download_all_reports` | ✅ | ✅ | ✅ | |
| `view_all_assets` | ✅ | ✅ | ✅ | |
| `view_all_schedules` | ✅ | ✅ | ✅ | |

**Assumption, flag if wrong:** the original task description only fully
specified Standard User's can/cannot list ("run scans, view own scans,
download reports" / "cannot manage users, cannot change settings"). The other
three roles' capabilities above were inferred from their names and the
stated Super Admin > (Security Analyst / Auditor) > Standard User hierarchy:
Security Analyst is treated as an operational role (broad scan/report
visibility, no user management, no audit log); Auditor as a read-only
compliance role (sees everything, including the audit log, but never *acts*
-- no running scans, no user management).

### 2a. Scan-control access rule (answers Claude 1's ownership question directly)

Two independent checks, both needed, neither substitutes for the other:

1. **Can this role act on scans at all, belonging to anyone?**
   `Permission.CONTROL_ANY_SCAN` -- granted to Super Admin and Security
   Analyst only. Deliberately separate from `view_all_scans`: Auditor
   holds `view_all_scans` (must see everything for oversight) but must
   **not** hold `control_any_scan` (must never act on anything -- that's
   what makes it an audit role rather than an operational one).
2. **Does this specific scan belong to the caller?** `standard_user`
   has neither `view_all_scans` nor `control_any_scan` -- their access
   to any individual scan (view or control: cancel/stop/pause/resume)
   is ownership-only, checked against `scans.created_by == user.id`.

Combined rule for `POST/GET /scans/{id}/{cancel,stop,pause,resume}`:
caller may act if `scan.created_by == user.id` **or** their role holds
`CONTROL_ANY_SCAN`. `app.security.dependencies.can_control_owned_resource`
implements exactly this check as a plain function (not a FastAPI
dependency -- it needs the scan's actual owner id, which requires a
repository lookup only the Scanner domain can perform):

```python
scan = await scan_repo.get_by_id(scan_id)
if scan is None:
    raise NotFoundError(...)
if not can_control_owned_resource(
    user, owner_id=scan.created_by, blanket_permission=Permission.CONTROL_ANY_SCAN
):
    raise AuthorizationError("You can only act on scans you created.")
```

For `GET /scans` (list) and `GET /scans/{id}` (read), the same
ownership-or-blanket-permission shape applies using `view_all_scans` /
`view_own_scans` instead: a caller with `view_all_scans` sees every
scan; a caller with only `view_own_scans` should have the list query
filtered to `created_by == user.id` (not fetched-then-403'd, since
there's no reason to reveal that other scans exist at all to a
`standard_user`).

`user.role` is a plain string on the `User` object returned by
`get_current_user` -- values are exactly `Role`'s four members in
`app/security/roles.py` (`"super_admin"`, `"security_analyst"`,
`"auditor"`, `"standard_user"`). Prefer `role_has_permission(user.role,
Permission.X)` over comparing the string directly, so this stays
correct if the matrix above changes later.

Enforcement:
- `app.security.dependencies.require_permission(Permission.X)` -- preferred for new routes; resilient to future changes in the matrix above.
- `app.security.dependencies.require_role(*roles)` -- kept for routes that genuinely need an exact role rather than a capability.
- `app.security.dependencies.can_control_owned_resource(user, owner_id=..., blanket_permission=...)` -- plain function (not a dependency) for the ownership-or-blanket-permission pattern in §2a.

`RUN_SCANS` / `VIEW_*_SCANS` / `CONTROL_ANY_SCAN` / `DOWNLOAD_*_REPORTS` are
defined here because the permission *names* are part of the shared
vocabulary, but enforcing them inside `app/api/v1/scans.py` and
`app/api/v1/reports.py` is outside this role's ownership area -- this is
the interface those routes should call, not yet wired in by Claude 2,
since that means editing files owned by the Scanner/Reports domains.

## 3. User Management API

Base path: `/api/v1/users`. Every route requires `Permission.MANAGE_USERS`
(Super Admin only) -- including the two `GET` routes, deliberately: a
Security Analyst or Auditor has no product need to browse the full user
directory through this endpoint (Auditor's oversight need is served by the
audit log itself).

| Method | Path | Purpose |
|---|---|---|
| POST | `/users` | Create a user |
| GET | `/users` | List users (paginated; filters: `role`, `is_active`, `search`) |
| GET | `/users/{id}` | Get one user |
| PATCH | `/users/{id}` | Update profile (`email`, `full_name` only) |
| DELETE | `/users/{id}` | Permanently delete |
| POST | `/users/{id}/disable` | Set `is_active=false` |
| POST | `/users/{id}/enable` | Set `is_active=true` |
| PATCH | `/users/{id}/role` | Assign a new role |
| POST | `/users/{id}/reset-password` | Issue a new temporary password |

Role/activation/password each have their own endpoint rather than folding
into one big `PATCH`, because each carries different permission and audit
semantics from a plain profile edit (in this case they all currently require
the same permission, but modeling them as distinct actions keeps that an
implementation detail rather than baking "these are the same thing" into the
API shape).

Pagination follows the existing shared envelope
(`app/schemas/common.py::PaginatedResponse`) used by `/targets` and other
list endpoints: `{items, page, page_size, total_items, total_pages}`.

**Delete vs. Disable:** `DELETE` is a real hard delete, per the spec's
explicit split between the two. `targets.created_by`, `scans.created_by`,
and `reports.generated_by` all foreign-key to `users.id` **without**
`ON DELETE CASCADE` or `SET NULL` (schema owned by the Scanner/Reports
domains -- see §5). A user with any scan/target/report history therefore
cannot be hard-deleted without a schema change this role doesn't own;
attempting it returns `409 Conflict` with a message telling the caller to
disable the account instead, rather than a raw `500`.

**Last-Super-Admin guard:** deleting, disabling, or demoting the last
remaining *active* Super Admin is blocked with `409 Conflict` -- an empty
Super Admin set is an unrecoverable lockout, since no other role can grant
`manage_users` back.

**Password reset:** no email/notification service exists anywhere in this
stack. `POST /users/{id}/reset-password` generates a random temporary
password and returns it once, in the response body, to the calling admin --
never emailed, never logged (the audit entry for `user.password_reset`
deliberately omits it). The admin is responsible for relaying it out of
band. `must_change_password: true` is included in the response as a signal
for a future forced-change-on-next-login flow; **that enforcement does not
exist yet** -- see §6.

## 4. Audit Log

Table: `audit_logs` (migration `0004_iam_rbac_and_audit`). Append-only by
design -- `AuditLogRepository` exposes `add()` and read methods only, no
`update`/`delete`. Rows are written as a side effect of the action they
record (`AuthService`, `UserManagementService`), never directly by a client.

Both `actor_user_id` and `target_user_id` are `ON DELETE SET NULL` (not
`CASCADE`) -- a user's presence in the audit trail must outlive that user
being deleted later, or the log becomes deletable by proxy through deleting
the account.

Read endpoint: `GET /api/v1/audit-logs`, requires `Permission.VIEW_AUDIT_LOG`
(Super Admin, Auditor). Filters: `action`, `actor_user_id`,
`target_user_id`, `since`, `until`. Same pagination envelope as §3.

Action names (`app/security/audit_actions.py::AuditAction`), `resource.verb`
convention:

| Action | Written by |
|---|---|
| `user.created` | `UserManagementService.create_user` |
| `user.deleted` | `UserManagementService.delete_user` |
| `user.disabled` | `UserManagementService.disable_user` |
| `user.enabled` | `UserManagementService.enable_user` |
| `user.role_changed` | `UserManagementService.assign_role` |
| `user.password_reset` | `UserManagementService.reset_password` |
| `user.profile_updated` | `UserManagementService.update_profile` |
| `auth.login_succeeded` | `AuthService.authenticate` |
| `auth.login_failed` | `AuthService.authenticate` (unknown user or wrong password -- indistinguishable on purpose, see §7) |
| `auth.login_rejected_inactive` | `AuthService.authenticate` (disabled account) |
| `auth.login_rejected_locked` | `AuthService.authenticate` (account locked, see registration/lockout note below) |
| `auth.account_locked` | `AuthService._register_failed_login` (lockout threshold just crossed) |
| `auth.registered` | `AuthService.register` |
| `auth.password_reset_requested` / `auth.password_reset_completed` / `auth.password_reset_failed` | `AuthService.request_password_reset` / `reset_password` |
| `auth.email_change_requested` / `auth.email_change_confirmed` | `AuthService.request_email_change` / `confirm_email_change` |
| `auth.session_revoked` / `auth.all_sessions_revoked` | `AuthService.revoke_session` / `revoke_all_sessions` |

## 5. Interface for other owners

These are the integration points this role needs from domains it doesn't
own, and vice versa -- interfaces only, per the project's ownership rule.

**Needed from Scanner/Reports domains:**
- `app/api/v1/scans.py`, `app/api/v1/reports.py` should call
  `require_permission(Permission.VIEW_ALL_SCANS)` /
  `Permission.DOWNLOAD_ALL_REPORTS` etc. where "all" vs. "own" visibility
  matters (e.g. a Security Analyst seeing every user's scans, not just
  their own). Not yet wired in -- currently every authenticated user can see
  every scan regardless of role, unchanged from before this pass.
- If `targets.created_by` / `scans.created_by` / `reports.generated_by`
  ever need `ON DELETE SET NULL` instead of the current implicit
  `RESTRICT`, that's a migration in those domains' schema, not this one's --
  seeing it come up because of §3's delete-vs-disable conflict, not
  proposing to change it unilaterally.

**Resolved for the Asset Management domain (Claude B):**
- `docs/contracts/ASSET_API_CONTRACT.md` flagged an open dependency for
  a permission covering cross-user asset visibility.
  `Permission.VIEW_ALL_ASSETS` now exists (granted to Super Admin,
  Security Analyst, Auditor -- mirrors `VIEW_ALL_SCANS`'s grant exactly).
  `app/api/v1/assets.py`'s `_can_view_all_assets` now calls
  `role_has_permission(user.role, Permission.VIEW_ALL_ASSETS)` in place
  of its interim `role == Role.SUPER_ADMIN` check. Only one permission
  was added -- viewing/managing your *own* assets was never gated behind
  a permission in the actual implementation (every authenticated user
  already gets that for free), so no `VIEW_OWN_ASSETS`/`MANAGE_ASSETS`
  equivalent was needed despite the contract doc's original three-permission
  sketch.

**Resolved for the Scheduling domain (Claude B):**
- `app/api/v1/schedules.py`'s `_can_view_all_schedules` had the same
  interim `role == Role.SUPER_ADMIN` check as Assets had, explicitly
  flagged as waiting on this domain. `Permission.VIEW_ALL_SCHEDULES`
  now exists -- deliberately its **own** permission, not reusing
  `VIEW_ALL_ASSETS`, even though both currently grant to the same three
  roles: "what's scheduled to run" and "what assets exist" are
  different concerns that happen to coincide today, and collapsing them
  would make that coincidence load-bearing for whichever role needs one
  without the other first. Same reasoning as Assets on the "own"
  side -- viewing your own schedules was never gated, so no
  `VIEW_OWN_SCHEDULES` was added either.

**Closed for the CVE Knowledge Center domain (Claude D) -- no permission
added, and this is now the final answer, not an open question:**
- `app/api/v1/cve_knowledge.py`'s `_owner_scope` reuses
  `Permission.VIEW_ALL_SCANS`. This was flagged across several rounds
  as a design question (own permission vs. shared) -- on inspection,
  every call site of `_owner_scope` uses it only to scope the
  "Affected Assets" sub-section of a CVE detail/comparison response
  (which of *this deployment's scans* found the CVE) -- that's scan
  data surfaced inside a Knowledge Center response, not Knowledge
  Center data itself. The Knowledge Center's actual content
  (search/detail/compare/bookmarks/history) has no permission gate at
  all, by design. A dedicated `Permission.VIEW_ALL_CVE_KNOWLEDGE` would
  be a same-behavior rename, not a behavior change, so none was added.
  `cve_knowledge.py`'s own docstring on `_owner_scope` has been updated
  to say so directly, so this stops surfacing as an open item in future
  rounds.

**Provided to every other domain:**
- `app.security.dependencies.get_current_user` -- now additionally rejects
  disabled accounts (previously only checked existence).
- `app.security.dependencies.require_permission(Permission.X)` /
  `require_role(*roles)`.
- `User.role`, `User.is_active` -- available on any `User` object obtained
  through `get_current_user`.

## 6. Known gaps

- **No tests yet for:** the migration itself (upgrade/downgrade round-trip),
  as opposed to the resulting schema/behavior (which is tested).

Closed since the previous version of this doc:
- ~~Self-service password change~~ -- `POST /api/v1/auth/change-password`
  (see §3a below). Frontend form at Settings.
- ~~Frontend: User Management pages, Audit Log page, role-aware route
  guarding~~ -- all implemented (`UserManagementPage`, `AuditLogPage`,
  `RequirePermission`).
- ~~Forced password change~~ -- `must_change_password` (migration
  0005) is now enforced end-to-end: `get_current_user` blocks every
  route except `/auth/me`/`/auth/change-password` for such a user
  (§3a), and the frontend redirects to a dedicated
  `ForcedPasswordChangePage` (`RequirePasswordChanged` /
  `RedirectIfPasswordAlreadyChanged` route guards) rather than
  surfacing raw 403s.

### 3a. Self-service password change

`POST /api/v1/auth/change-password` -- any authenticated, active user,
no permission beyond being logged in. Body: `{current_password,
new_password}`. Requires the current password (unlike admin-initiated
reset in §3, which doesn't -- the admin isn't the account holder, so
there's nothing to prove there beyond `manage_users`).

Rate-limited per user id (not IP, unlike login -- reaching this
endpoint at all already requires a valid token, so the useful signal
is repeated wrong-password guesses against one account, not request
volume from one network address).

On success, **every refresh token for that user is revoked** -- every
other logged-in session (another device, a forgotten browser tab) is
forced to re-authenticate. The caller's own current access token
keeps working for its remaining ~15-minute lifetime (unavoidable,
it's stateless), but they'll need to log back in once it expires too,
same as everywhere else. This is deliberate: a password change is
exactly the moment to assume the old credential may have been
compromised.

Audit actions: `user.password_changed` on success,
`auth.password_change_failed` on a wrong current-password attempt
(kept distinct from `auth.login_failed` -- conflating the two would
mislead an Auditor reviewing login history with entries that weren't
actually login attempts).

## 7. Security notes

- Login failure responses are identical for "no such user," "wrong
  password," and "disabled account" -- both in message text and, per
  `KI-002` (see `KNOWN_ISSUES.md`), in timing. A disabled account should not
  be distinguishable from a wrong password by the person trying to log into
  it.
- A still-valid access token issued before an account is disabled stops
  working on its next request (`get_current_user` re-checks `is_active`
  against the database every time, not just at login) rather than remaining
  valid for the rest of its ~15-minute lifetime.
