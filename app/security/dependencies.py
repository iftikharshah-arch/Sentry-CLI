"""
Reusable auth dependencies/decorators for FastAPI routes.

Updated for real multi-user RBAC (IAM_AND_RBAC.md, migration
0004_iam_rbac_and_audit): resolves a bearer token to a real `users`
row, rejects disabled accounts, and exposes both a raw role-check
(`require_role`, kept for any call site that genuinely wants an exact
role rather than a capability) and a permission-check
(`require_permission`, the preferred hook for new routes -- see
app.security.roles for why permission-based checks are more resilient
to future role changes than hardcoding role names at each route).

Two-tier `get_current_user` (migration 0005_must_change_password,
IAM_AND_RBAC.md §3a): `get_current_user` -- the name every other
domain's routes already import and depend on, unchanged -- now also
rejects a user whose `must_change_password` flag is set, with a
distinct `PASSWORD_CHANGE_REQUIRED` error code so the frontend can
redirect rather than show a generic auth error. `/auth/me` and
`/auth/change-password` are the two routes that must keep working for
such a user (they need to see their own state, and need to be able to
actually clear the flag), so they use
`get_current_user_allow_password_change_pending` instead -- the same
resolution, minus that one check. No other file needed to change for
this: `get_current_user`'s name and signature are identical to before,
every existing `Depends(get_current_user)` elsewhere in the codebase
now enforces this automatically.

(Caught during a coverage audit: this docstring used to say "does NOT
assume a User model/repository, since DATABASE_SCHEMA.md is not yet
published" -- that was true when this file was first written, before
DATABASE_SCHEMA.md existed, but the file itself was updated once real
models landed and this comment was never updated to match. Fixed now.)
"""

import uuid

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthenticationError, AuthorizationError
from app.db.session import get_db_session
from app.models.user import User
from app.repositories.user_repository import UserRepository
from app.security.roles import Permission, role_has_permission
from app.security.tokens import TokenType, decode_token

_bearer_scheme = HTTPBearer(auto_error=True)


def get_current_subject(
    credentials: HTTPAuthorizationCredentials = Depends(_bearer_scheme),
) -> str:
    """
    FastAPI dependency: validates the bearer access token and returns
    the token's `sub` claim. Raises AuthenticationError (-> 401 via the
    global handler) on any failure.
    """
    payload = decode_token(credentials.credentials, expected_type=TokenType.ACCESS)
    return payload["sub"]


async def get_current_user_allow_password_change_pending(
    subject: str = Depends(get_current_subject),
    session: AsyncSession = Depends(get_db_session),
) -> User:
    """
    Resolves the token subject to a real `users` row. This is the base
    resolution -- use `get_current_user` (below) for every route
    except the two that must remain reachable by a user who hasn't
    changed their password yet (`GET /auth/me`,
    `POST /auth/change-password`).

    Rejects a disabled account (is_active=false) with the same
    AuthenticationError used for "doesn't exist" -- a still-valid
    access token issued before disablement must not keep working for
    its remaining ~15 minutes, and the caller shouldn't be able to
    distinguish "disabled" from "deleted" from this response alone
    (same reasoning as login's identical invalid-credentials message).
    """
    user = await UserRepository(session).get_by_id(uuid.UUID(subject))
    if user is None or not user.is_active:
        raise AuthenticationError("User no longer exists.")
    return user


async def get_current_user(
    user: User = Depends(get_current_user_allow_password_change_pending),
) -> User:
    """
    The dependency every route except `/auth/me` and
    `/auth/change-password` should use. Adds one check on top of the
    base resolution: a user with `must_change_password=True` (set by
    UserManagementService.create_user / reset_password whenever an
    admin chooses a password on someone else's behalf) is blocked from
    everything else until they clear it themselves via
    AuthService.change_password.

    Distinct `error_code="PASSWORD_CHANGE_REQUIRED"` rather than the
    generic AuthorizationError code, so the frontend can redirect to
    the change-password flow instead of showing a bare permission
    error.
    """
    if user.must_change_password:
        raise AuthorizationError(
            "You must change your password before continuing.",
            error_code="PASSWORD_CHANGE_REQUIRED",
        )
    return user


def require_role(*allowed_roles: str):
    """
    Dependency factory for exact-role route protection. Prefer
    `require_permission` for new routes -- this stays available for
    call sites that genuinely need a specific role rather than a
    capability (e.g. an endpoint that is Super-Admin-only by design,
    not just "whoever currently happens to have some permission").

    Usage:
        @router.get("/admin-only", dependencies=[Depends(require_role("super_admin"))])
    """

    def _dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise AuthorizationError(
                f"Role '{user.role}' is not permitted to perform this action."
            )
        return user

    return _dependency


def require_permission(permission: Permission):
    """
    Dependency factory for capability-based route protection --
    IAM_AND_RBAC.md §2's ROLE_PERMISSIONS matrix is the single source
    of truth for which roles grant `permission`, so routes stay
    correct automatically if that matrix ever changes, unlike
    `require_role` which would need every call site updated by hand.

    Usage:
        @router.post("/users", dependencies=[Depends(require_permission(Permission.MANAGE_USERS))])
    """

    def _dependency(user: User = Depends(get_current_user)) -> User:
        if not role_has_permission(user.role, permission):
            raise AuthorizationError(
                f"Role '{user.role}' does not have the '{permission.value}' permission."
            )
        return user

    return _dependency


def can_control_owned_resource(user: User, *, owner_id: uuid.UUID, blanket_permission: Permission) -> bool:
    """
    Ownership-or-blanket-permission check for actions on a resource
    the caller may or may not have created -- written for the Scanner
    domain's cancel/stop/pause/resume routes (IAM_AND_RBAC.md §2a), but
    generic to any "own it, or have the role that lets you act on
    anyone's" pattern.

    Deliberately a plain function, not a FastAPI dependency: unlike
    `require_permission`, this needs the resource's actual owner id,
    which only the caller's own repository lookup can provide (a scan,
    here) -- this role has no access to that table. Call it *after*
    fetching the resource yourself:

        scan = await scan_repo.get_by_id(scan_id)
        if scan is None:
            raise NotFoundError(...)
        if not can_control_owned_resource(
            user, owner_id=scan.created_by, blanket_permission=Permission.CONTROL_ANY_SCAN
        ):
            raise AuthorizationError("You can only act on scans you created.")
    """
    return user.id == owner_id or role_has_permission(user.role, blanket_permission)
