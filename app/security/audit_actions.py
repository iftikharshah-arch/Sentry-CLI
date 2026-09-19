"""
Audit action name constants -- IAM_AND_RBAC.md §4 is the authoritative
list; this module is that list's code-level mirror. Dotted
`resource.verb` convention, matching AuditLog.action's docstring.

Kept as plain string constants (not a DB-level enum/CHECK) so adding a
new auditable action is a code change here, not a migration -- same
reasoning as Permission in app/security/roles.py.
"""

from enum import StrEnum


class AuditAction(StrEnum):
    USER_CREATED = "user.created"
    USER_DELETED = "user.deleted"
    USER_DISABLED = "user.disabled"
    USER_ENABLED = "user.enabled"
    USER_ROLE_CHANGED = "user.role_changed"
    USER_PASSWORD_RESET = "user.password_reset"
    USER_PASSWORD_CHANGED = "user.password_changed"
    USER_PROFILE_UPDATED = "user.profile_updated"
    AUTH_LOGIN_SUCCEEDED = "auth.login_succeeded"
    AUTH_LOGIN_FAILED = "auth.login_failed"
    AUTH_LOGIN_REJECTED_INACTIVE = "auth.login_rejected_inactive"
    AUTH_LOGIN_REJECTED_LOCKED = "auth.login_rejected_locked"
    AUTH_ACCOUNT_LOCKED = "auth.account_locked"
    AUTH_PASSWORD_CHANGE_FAILED = "auth.password_change_failed"
    AUTH_REGISTERED = "auth.registered"
    AUTH_PASSWORD_RESET_REQUESTED = "auth.password_reset_requested"
    AUTH_PASSWORD_RESET_COMPLETED = "auth.password_reset_completed"
    AUTH_PASSWORD_RESET_FAILED = "auth.password_reset_failed"
    AUTH_EMAIL_CHANGE_REQUESTED = "auth.email_change_requested"
    AUTH_EMAIL_CHANGE_CONFIRMED = "auth.email_change_confirmed"
    AUTH_SESSION_REVOKED = "auth.session_revoked"
    AUTH_ALL_SESSIONS_REVOKED = "auth.all_sessions_revoked"
