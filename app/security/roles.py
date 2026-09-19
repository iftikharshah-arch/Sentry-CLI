"""
Role and permission definitions -- IAM_AND_RBAC.md is the binding
contract for this module. Any change to role names or the permission
matrix must be reflected there in the same change.

Design note: roles are stored on `users.role` as plain text (see
migration 0004_iam_rbac_and_audit.py), constrained by a DB-level CHECK
rather than a Postgres ENUM type, matching this schema's existing
convention (DATABASE_SCHEMA.md never used native enums either -- see
e.g. `scans.status`, `finding_cves.confidence`). Permissions are never
stored; they're derived from role at request time via ROLE_PERMISSIONS
below, so adding a permission to a role is a code change, not a
migration.
"""

from enum import StrEnum


class Role(StrEnum):
    SUPER_ADMIN = "super_admin"
    SECURITY_ANALYST = "security_analyst"
    AUDITOR = "auditor"
    STANDARD_USER = "standard_user"


class Permission(StrEnum):
    # User & access management
    MANAGE_USERS = "manage_users"  # create/update/deactivate users, change roles
    ACCESS_ADMIN_SETTINGS = "access_admin_settings"
    VIEW_AUDIT_LOG = "view_audit_log"

    # Scans (Scanner domain, permission-checking only lives here --
    # actual enforcement in app/api/v1/scans.py is out of this role's
    # ownership area; see IAM_AND_RBAC.md "Interface for other owners")
    RUN_SCANS = "run_scans"
    VIEW_OWN_SCANS = "view_own_scans"
    VIEW_ALL_SCANS = "view_all_scans"
    # Cancel/stop/pause/resume on a scan the caller did NOT create.
    # Deliberately separate from VIEW_ALL_SCANS: Auditor must see every
    # scan but never act on one, so "can see it" and "can control it"
    # cannot be the same permission. Control over a scan you DID
    # create is granted by RUN_SCANS plus an ownership check the
    # Scanner domain performs itself (see IAM_AND_RBAC.md §2a) -- this
    # permission only covers acting on someone else's scan.
    CONTROL_ANY_SCAN = "control_any_scan"
    VIEW_ALL_TARGETS = "view_all_targets"
    SCAN_ANY_TARGET = "scan_any_target"

    # Reports
    DOWNLOAD_OWN_REPORTS = "download_own_reports"
    DOWNLOAD_ALL_REPORTS = "download_all_reports"

    # Assets (Asset Management domain, Claude B). Deliberately just the
    # one permission, not a VIEW_OWN_ASSETS/VIEW_ALL_ASSETS pair like
    # Scans: unlike scans, viewing your OWN assets has never required a
    # permission in app/api/v1/assets.py -- every authenticated user can
    # already CRUD assets they own with no gate at all. The only gap was
    # cross-user visibility ("view everyone's assets"), which
    # _can_view_all_assets() covered with a hardcoded
    # `role == Role.SUPER_ADMIN` check as an explicitly-flagged interim
    # measure (see that module's AUTHORIZATION NOTE) pending this entry.
    VIEW_ALL_ASSETS = "view_all_assets"
    MANAGE_ALL_ASSETS = "manage_all_assets"

    # Schedules (Scheduling domain, Claude B). Deliberately its own
    # permission, not shared with VIEW_ALL_ASSETS: "what's scheduled to
    # run" and "what assets exist" are different concerns that happen
    # to currently map to the same three roles -- collapsing them would
    # make that coincidence load-bearing, and the first role that needs
    # one without the other (e.g. an auditor reviewing scheduled scan
    # cadence without needing full asset-inventory visibility) would be
    # stuck. Same interim-placeholder story as Assets: replaces
    # schedules.py's hardcoded `role == Role.SUPER_ADMIN`
    # (`_can_view_all_schedules`) -- own-schedule access was never
    # gated behind a permission there either, only cross-user
    # visibility needed one.
    VIEW_ALL_SCHEDULES = "view_all_schedules"
    CONTROL_ANY_SCHEDULE = "control_any_schedule"


# Permission matrix. Explicit and total (every Role has an entry) so a
# typo'd/missing role fails loudly (KeyError) rather than silently
# granting zero -- or worse, being treated as falsy -- permissions.
#
# ASSUMPTION (spec only fully detailed Standard User's can/cannot list;
# the other three roles' capabilities were inferred from their names
# and the stated hierarchy -- Super Admin > Security Analyst / Auditor
# > Standard User. Flag if this doesn't match intent):
#   - Security Analyst: an operational security role -- runs scans and
#     needs visibility across all scans/reports to do analysis, but
#     doesn't manage users or see the audit log (that's compliance,
#     not analysis).
#   - Auditor: read-only compliance/oversight role -- sees everything
#     (all scans, all reports, the audit log itself) but never *acts*
#     (no running scans, no user management). This is the one role
#     that gets VIEW_AUDIT_LOG besides Super Admin.
#   - Standard User: exactly the spec's explicit list, nothing more.
ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.SUPER_ADMIN: frozenset(Permission),  # every permission
    Role.SECURITY_ANALYST: frozenset(
        {
            Permission.RUN_SCANS,
            Permission.VIEW_OWN_SCANS,
            Permission.VIEW_ALL_SCANS,
            Permission.CONTROL_ANY_SCAN,
            Permission.VIEW_ALL_TARGETS,
            Permission.SCAN_ANY_TARGET,
            Permission.DOWNLOAD_OWN_REPORTS,
            Permission.DOWNLOAD_ALL_REPORTS,
            Permission.VIEW_ALL_ASSETS,
            Permission.MANAGE_ALL_ASSETS,
            Permission.VIEW_ALL_SCHEDULES,
            Permission.CONTROL_ANY_SCHEDULE,
        }
    ),
    Role.AUDITOR: frozenset(
        {
            Permission.VIEW_AUDIT_LOG,
            Permission.VIEW_ALL_SCANS,
            Permission.VIEW_ALL_TARGETS,
            Permission.DOWNLOAD_ALL_REPORTS,
            Permission.VIEW_ALL_ASSETS,
            Permission.VIEW_ALL_SCHEDULES,
        }
    ),
    Role.STANDARD_USER: frozenset(
        {
            Permission.RUN_SCANS,
            Permission.VIEW_OWN_SCANS,
            Permission.DOWNLOAD_OWN_REPORTS,
        }
    ),
}


def role_has_permission(role: str, permission: Permission) -> bool:
    """
    True if `role` grants `permission`. Unknown role strings (e.g. DB
    drift, a bug elsewhere) return False rather than raising -- a
    permission check is the wrong place to surface a data-integrity
    problem; that's what the `users.role` CHECK constraint is for.
    """
    try:
        return permission in ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return False


VALID_ROLE_VALUES: tuple[str, ...] = tuple(role.value for role in Role)
