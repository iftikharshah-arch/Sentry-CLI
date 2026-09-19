# Database Schema

Version 1.0 — this is the first delivered copy of this document.
Comments in `0001_initial_schema.py`/`0002_add_finding_cves_confidence.py`
reference a `DATABASE_SCHEMA.md v1.0.1`/`v1.0.2` that migrations were
supposedly written against — that file was never actually found
anywhere in this repository (checked directly, same gap this project's
own status reports flag for `API_CONTRACTS.md`/`ARCHITECTURE.md`).
This document is written *from* the real migration DDL as it exists
today, not reconstructed from those comments' claims about an earlier
version — where a migration's comment and the actual DDL it applies
would imply different things, the DDL is what's documented here.

**Ownership note:** written by Claude 2 (Authentication & Users) as
the contributor with the broadest cross-cutting view (owns the
migration files themselves, which aren't domain-partitioned in this
repo — one shared `database/versions/` directory). `users`,
`refresh_tokens`, and `audit_logs` are this role's own tables, fully
authoritative here. `targets`, `scans`, `scan_modules`, `findings`,
`cves`, `finding_cves`, and `reports` belong to other domains
(Scanner, CVE Intelligence, Reports) — documented here as observed
directly from `0001_initial_schema.py`'s real DDL, accurately, but
without claiming design authority over them. If those domains change
their tables, this doc needs updating by whoever owns the change, same
as any other shared-surface edit.

Source of truth: `backend/database/versions/*.py`. If this document
and a migration ever disagree, the migration is correct and this
document is stale — file it as a KNOWN_ISSUES.md entry rather than
trusting the doc.

---

## Migration history

| Revision | Adds | Down-revision |
|---|---|---|
| `0001_initial_schema` | all 9 original tables | — (root) |
| `0002_add_finding_cves_confidence` | `finding_cves.confidence` | `0001_initial_schema` |
| `0003_scans_completed_at_idx` | index on `scans.completed_at` | `0002_add_finding_cves_confidence` |
| `0004_iam_rbac_and_audit` | `users` RBAC columns, `audit_logs` table | `0003_scans_completed_at_idx` |
| `0005_must_change_password` | `users.must_change_password` | `0004_iam_rbac_and_audit` |

All tables use `pgcrypto`'s `gen_random_uuid()` as a DB-level default
for UUID primary keys (`0001_initial_schema` enables the extension),
not an application-side default — see `models/_mixins.py`'s
`UUIDPrimaryKeyMixin`.

---

## `users` *(this role's table)*

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | UUID | no | `gen_random_uuid()` | PK |
| `username` | VARCHAR(64) | no | — | unique |
| `email` | VARCHAR(255) | no | — | unique |
| `password_hash` | VARCHAR(255) | no | — | argon2, see `security/passwords.py` |
| `role` | VARCHAR(32) | no | `'standard_user'` | CHECK: one of `super_admin`, `security_analyst`, `auditor`, `standard_user` (`ck_users_role_valid`, migration 0004). Originally defaulted `'admin'` (Phase 1 single-admin); migration 0004 changes the default and migrates existing `'admin'` rows to `'super_admin'`. |
| `is_active` | BOOLEAN | no | `true` | migration 0004. `false` = disabled account, rejected at login and by `get_current_user` on every subsequent request. |
| `full_name` | VARCHAR(255) | yes | — | migration 0004 |
| `must_change_password` | BOOLEAN | no | `false` | migration 0005. Set by `UserManagementService.create_user`/`reset_password`; cleared by `AuthService.change_password`. Enforced in `get_current_user` (blocks every route except `/auth/me`, `/auth/change-password` — see `IAM_AND_RBAC.md` §3a). |
| `created_at` | TIMESTAMPTZ | no | `now()` | |
| `updated_at` | TIMESTAMPTZ | no | `now()`, `onupdate=now()` | migration 0004. Server-side `onupdate` — see `KNOWN_ISSUES.md` KI-007 for a real async-driver footgun this caused (`MissingGreenlet` if read right after a commit without an explicit `session.refresh()`). |
| `last_login_at` | TIMESTAMPTZ | yes | — | set by `UserRepository.mark_login` on successful login |

No indexes beyond the two unique constraints (username, email) — this
table is never expected to be large enough to need one.

## `refresh_tokens` *(this role's table)*

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | UUID | no | `gen_random_uuid()` | PK |
| `user_id` | UUID | no | — | FK → `users.id`, **ON DELETE CASCADE** |
| `token_hash` | VARCHAR(255) | no | — | unique. Raw token never stored — see `repositories/refresh_token_repository.py::hash_token` |
| `expires_at` | TIMESTAMPTZ | no | — | 7 days from issue |
| `revoked` | BOOLEAN | no | `false` | set on logout, rotation (ADR-0004: old token revoked when a new one is issued on refresh), self-service password change (revokes *all* of a user's tokens), and detected token reuse (KI-003: revokes *all* tokens for that user, on the assumption a reused-and-already-revoked token means theft, not just a stale tab) |
| `created_at` | TIMESTAMPTZ | no | `now()` | |

Index: `idx_refresh_tokens_user_id` on `user_id`.

`ON DELETE CASCADE` here is deliberate and different from every other
FK to `users.id` in this schema (all `RESTRICT` by default) — a
deleted user's own refresh tokens have no reason to survive them,
unlike their audit trail or their scan/target/report history.

## `audit_logs` *(this role's table)*

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | UUID | no | `gen_random_uuid()` | PK |
| `actor_user_id` | UUID | yes | — | FK → `users.id`, **ON DELETE SET NULL** |
| `action` | VARCHAR(64) | no | — | see `security/audit_actions.py::AuditAction` for the full enumerated list |
| `target_user_id` | UUID | yes | — | FK → `users.id`, **ON DELETE SET NULL** |
| `resource_type` | VARCHAR(64) | yes | — | currently unused (no non-user resource writes audit entries yet) |
| `resource_id` | VARCHAR(64) | yes | — | currently unused, same reason |
| `ip_address` | VARCHAR(45) | yes | — | IPv6-sized |
| `user_agent` | VARCHAR(512) | yes | — | |
| `event_metadata` | JSON | yes | — | free-form, action-specific (e.g. `{"old_role": ..., "new_role": ...}` for `user.role_changed`) |
| `created_at` | TIMESTAMPTZ | no | `now()` | |

Indexes: `actor_user_id`, `created_at`, `action`.

Append-only by design — `AuditLogRepository` exposes `add()` and reads
only, no `update`/`delete`. Both FKs use `SET NULL` rather than
`CASCADE`, unlike `refresh_tokens`: a user's audit trail must outlive
that user being deleted later, or the log becomes deletable by proxy
through deleting the account (see `IAM_AND_RBAC.md` §4).

---

## `targets` *(Scanner domain — documented as observed, not owned)*

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | UUID | no | `gen_random_uuid()` | PK |
| `value` | VARCHAR(255) | no | — | |
| `target_type` | VARCHAR(16) | no | — | CHECK: `domain` or `ip` |
| `created_by` | UUID | no | — | FK → `users.id`, default RESTRICT (no `ondelete` specified) |
| `created_at` | TIMESTAMPTZ | no | `now()` | |

Unique on `(value, target_type)`. Index on `value`.

## `scans` *(Scanner domain — documented as observed, not owned)*

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | UUID | no | `gen_random_uuid()` | PK |
| `target_id` | UUID | no | — | FK → `targets.id` |
| `created_by` | UUID | no | — | FK → `users.id`, RESTRICT. This is the column `IAM_AND_RBAC.md` §2a's ownership checks compare against. |
| `status` | VARCHAR(24) | no | — | CHECK: `PENDING`, `RUNNING`, `COMPLETED`, `COMPLETED_WITH_ERRORS`, `CANCELLED`, `FAILED` |
| `progress_percentage` | SMALLINT | no | `0` | CHECK: 0–100 |
| `current_module` | VARCHAR(64) | yes | — | |
| `cancellation_requested` | BOOLEAN | no | `false` | |
| `overall_risk_score` | NUMERIC(4,1) | yes | — | |
| `started_at` / `completed_at` | TIMESTAMPTZ | yes | — | |
| `created_at` | TIMESTAMPTZ | no | `now()` | |

Indexes: `target_id`, `status`, `created_at`, and (migration 0003)
`completed_at` — added specifically for the Dashboard's query patterns
(`ORDER BY`/`WHERE` on completion time).

**Known gap this schema doesn't fix on its own:** no ownership
enforcement exists at the query layer for `scans` reads yet — see
`KNOWN_ISSUES.md` KI-009. The column (`created_by`) has existed since
`0001_initial_schema`; the application-layer filtering on it does not
yet, for this table specifically (it does for `dashboard`/`reports`
reads, per `IAM_AND_RBAC.md` §2a).

## `scan_modules` *(Scanner domain — documented as observed, not owned)*

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | UUID | no | `gen_random_uuid()` | PK |
| `scan_id` | UUID | no | — | FK → `scans.id`, **ON DELETE CASCADE** |
| `module_name` | VARCHAR(64) | no | — | e.g. `port_scanner` |
| `order_index` | SMALLINT | no | — | |
| `status` | VARCHAR(16) | no | — | CHECK: `PENDING`, `RUNNING`, `COMPLETED`, `FAILED`, `SKIPPED` |
| `raw_data` | JSONB | yes | — | module-specific payload, e.g. `{"open_ports": [...]}` for `port_scanner` |
| `summary` | TEXT | yes | — | |
| `error_message` | TEXT | yes | — | |
| `started_at` / `completed_at` | TIMESTAMPTZ | yes | — | |

Unique on `(scan_id, module_name)`. Index on `scan_id`.

## `findings` *(Scanner domain — documented as observed, not owned)*

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | UUID | no | `gen_random_uuid()` | PK |
| `scan_id` | UUID | no | — | FK → `scans.id`, **ON DELETE CASCADE** |
| `scan_module_id` | UUID | no | — | FK → `scan_modules.id`, **ON DELETE CASCADE** |
| `module_name` | VARCHAR(64) | no | — | denormalized copy of the owning module's name |
| `category` | VARCHAR(64) | no | — | |
| `title` | VARCHAR(255) | no | — | |
| `description` | TEXT | no | — | |
| `severity` | VARCHAR(16) | no | — | CHECK: `info`, `low`, `medium`, `high`, `critical` |
| `evidence` | TEXT | yes | — | |
| `cvss_score` | NUMERIC(3,1) | yes | — | |
| `confirmed` | BOOLEAN | no | `true` | |
| `created_at` | TIMESTAMPTZ | no | `now()` | |

Indexes: `scan_id`, `severity`.

## `cves` *(CVE Intelligence domain — documented as observed, not owned)*

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | UUID | no | `gen_random_uuid()` | PK |
| `cve_id` | VARCHAR(32) | no | — | unique, e.g. `CVE-2024-12345` |
| `description` | TEXT | no | — | |
| `cvss_score` | NUMERIC(3,1) | yes | — | |
| `cvss_vector` | VARCHAR(128) | yes | — | |
| `source` | VARCHAR(16) | no | — | CHECK: `NVD` or `CIRCL` |
| `published_date` | DATE | yes | — | |
| `raw_data` | JSONB | yes | — | full upstream API payload |
| `fetched_at` | TIMESTAMPTZ | no | `now()` | |

Unique index on `cve_id`.

## `finding_cves` *(CVE Intelligence domain — documented as observed, not owned)*

Pure association table, composite PK. Modeled as `FindingCve` inside
`models/cve.py` alongside `Cve`, not in its own file:

| Column | Type | Nullable | Notes |
|---|---|---|---|
| `finding_id` | UUID | no | FK → `findings.id`, **ON DELETE CASCADE**, part of composite PK |
| `cve_id` | UUID | no | FK → `cves.id`, **ON DELETE CASCADE**, part of composite PK |
| `confidence` | VARCHAR(16) | no | migration 0002. CHECK: `HIGH`, `MEDIUM`, `LOW` |

## `reports` *(Reports domain — documented as observed, not owned)*

| Column | Type | Nullable | Default | Notes |
|---|---|---|---|---|
| `id` | UUID | no | `gen_random_uuid()` | PK |
| `scan_id` | UUID | no | — | FK → `scans.id`, **ON DELETE CASCADE** |
| `format` | VARCHAR(8) | no | — | CHECK: `pdf` or `json` |
| `file_path` | VARCHAR(512) | no | — | |
| `generated_by` | UUID | no | — | FK → `users.id`, RESTRICT. This is the column `IAM_AND_RBAC.md` §2a's report-ownership check reads (via the owning `scan.created_by`, not this column directly — see note below). |
| `generated_at` | TIMESTAMPTZ | no | `now()` | |

Index on `scan_id`.

**Note on ownership check plumbing:** `GET /reports/{scan_id}`'s
access check (`api/v1/reports.py`) compares against `scans.created_by`,
not this table's own `generated_by` — the scan's creator is who the
report "belongs to" for access purposes, which isn't necessarily the
same user who happened to trigger generation (e.g. eager
generation-on-completion, not a manual request). `generated_by` is
purely a record of who/what triggered that specific generation run.

---

## FK `ondelete` summary

Worth having in one place, since the pattern differs table to table
and it's easy to assume more consistency than actually exists:

| FK | ondelete | Why |
|---|---|---|
| `refresh_tokens.user_id → users.id` | CASCADE | Tokens have no reason to outlive their user. |
| `audit_logs.actor_user_id → users.id` | SET NULL | Audit trail must outlive the actor being deleted. |
| `audit_logs.target_user_id → users.id` | SET NULL | Same, for the subject of the action. |
| `targets.created_by → users.id` | RESTRICT (default) | Blocks hard-deleting a user with target history — see `IAM_AND_RBAC.md` §3's delete-vs-disable split. |
| `scans.created_by → users.id` | RESTRICT (default) | Same reasoning. |
| `reports.generated_by → users.id` | RESTRICT (default) | Same reasoning. |
| `scan_modules.scan_id → scans.id` | CASCADE | Modules have no independent meaning without their scan. |
| `findings.scan_id → scans.id` | CASCADE | Same. |
| `findings.scan_module_id → scan_modules.id` | CASCADE | Same. |
| `finding_cves.*` (both sides) | CASCADE | Pure association rows, meaningless once either side is gone. |
| `reports.scan_id → scans.id` | CASCADE | A report has no meaning without its scan. |
