"""
User management service -- business logic behind Claude 2's User
Management deliverable (IAM_AND_RBAC.md §3): create/delete/disable/
enable/reset-password/assign-role, each of which writes an audit_logs
row (§4). Per ARCHITECTURE.md §1, this talks to repositories only.

Every mutating method commits at the end (not just flush) and returns
-- get_db_session (app/db/session.py) has no auto-commit, so without
an explicit commit here a write would be rolled back when the
request-scoped session closes. Same fix applied to AuthService for the
same reason; see that file's docstring for the fuller explanation.

Every mutating method takes `actor` (the authenticated admin performing
the action) purely for audit attribution -- permission enforcement
itself happens earlier, at the route layer, via
app.security.dependencies.require_permission.
"""

import secrets
import uuid

from sqlalchemy.exc import IntegrityError

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppException
from app.models.audit_log import AuditLog
from app.models.user import User
from app.repositories.audit_log_repository import AuditLogRepository
from app.repositories.user_repository import UserRepository
from app.security.audit_actions import AuditAction
from app.security.passwords import hash_password
from app.security.roles import VALID_ROLE_VALUES
from app.services.notifications.event_types import NotificationEventType
from app.services.notifications.notification_service import NotificationService


class UserManagementService:
    def __init__(self, user_repo: UserRepository, audit_log_repo: AuditLogRepository) -> None:
        self.user_repo = user_repo
        self.audit_log_repo = audit_log_repo

    async def create_user(
        self,
        *,
        actor: User,
        username: str,
        email: str,
        password: str,
        role: str,
        full_name: str | None = None,
    ) -> User:
        self._validate_role(role)

        if await self.user_repo.get_by_username(username) is not None:
            raise ConflictError(f"Username '{username}' is already taken.")
        if await self.user_repo.get_by_email(email) is not None:
            raise ConflictError(f"Email '{email}' is already registered.")

        user = User(
            username=username,
            email=email,
            full_name=full_name,
            password_hash=hash_password(password),
            role=role,
            # Admin chose this password, not the account holder -- force
            # a change on first real use (IAM_AND_RBAC.md §3a).
            must_change_password=True,
        )
        await self.user_repo.add(user)
        await self._log(
            actor=actor,
            action=AuditAction.USER_CREATED,
            target_user=user,
            metadata={"role": role},
        )

        # In-app notification to the NEW account itself (not the
        # admin/actor who created it) -- `user.id` is already populated
        # here since BaseRepository.add() flushes, and the users table's
        # PK is a DB-generated gen_random_uuid() default that flush
        # already round-tripped via RETURNING. Deliberately not also
        # notifying other Super Admins about the creation -- that's a
        # separate "admin awareness" concern the audit log (just
        # written above) already serves; this notification is the new
        # user's own welcome/first-login signal. notify() only flushes,
        # so it rides on the commit immediately after.
        await NotificationService(self.user_repo.session).notify(
            user_id=user.id,
            event_type=NotificationEventType.ACCOUNT_CREATED,
            title="Your account has been created",
            body="You'll be asked to set a new password on first login.",
            metadata={"role": role},
        )

        await self.user_repo.session.commit()
        await self.user_repo.session.refresh(user)
        return user

    async def delete_user(self, *, actor: User, user_id: uuid.UUID) -> None:
        user = await self._get_or_404(user_id)
        await self._guard_last_super_admin(user, action="delete")

        # Hard delete, per the spec's explicit split between "Delete
        # User" and "Disable User". targets/scans/reports FK to
        # users.id WITHOUT ondelete=CASCADE or SET NULL (schema owned
        # by the Scanner/Reports domains, out of this role's ownership
        # area -- see IAM_AND_RBAC.md "Interface for other owners"), so
        # a user with any scan history genuinely cannot be hard-deleted
        # without a schema change this role doesn't own. Surface that
        # as a clear, actionable 409 rather than a raw 500.
        try:
            await self.user_repo.delete(user)
        except IntegrityError as exc:
            # get_db_session's own exception handler rolls back the
            # session; nothing further happens on it in this request.
            raise ConflictError(
                "This user has associated targets, scans, or reports and cannot be "
                "permanently deleted. Disable the account instead to preserve that "
                "history while revoking access."
            ) from exc

        # Logged with target_user_id already gone (ON DELETE SET NULL
        # means this FK will read back as NULL later) -- store the
        # username in metadata so the trail still reads sensibly.
        await self._log(
            actor=actor,
            action=AuditAction.USER_DELETED,
            target_user=None,
            metadata={"deleted_username": user.username, "deleted_user_id": str(user.id)},
        )
        await self.user_repo.session.commit()

    async def disable_user(self, *, actor: User, user_id: uuid.UUID) -> User:
        user = await self._get_or_404(user_id)
        await self._guard_last_super_admin(user, action="disable")

        user.is_active = False
        await self.user_repo.session.flush()
        await self._log(actor=actor, action=AuditAction.USER_DISABLED, target_user=user)
        await self.user_repo.session.commit()
        await self.user_repo.session.refresh(user)
        return user

    async def enable_user(self, *, actor: User, user_id: uuid.UUID) -> User:
        user = await self._get_or_404(user_id)
        user.is_active = True
        await self.user_repo.session.flush()
        await self._log(actor=actor, action=AuditAction.USER_ENABLED, target_user=user)
        await self.user_repo.session.commit()
        await self.user_repo.session.refresh(user)
        return user

    async def assign_role(self, *, actor: User, user_id: uuid.UUID, role: str) -> User:
        self._validate_role(role)
        user = await self._get_or_404(user_id)

        if user.role == role:
            return user

        if user.role == "super_admin" and role != "super_admin":
            await self._guard_last_super_admin(user, action="change the role of")

        old_role = user.role
        user.role = role
        await self.user_repo.session.flush()
        await self._log(
            actor=actor,
            action=AuditAction.USER_ROLE_CHANGED,
            target_user=user,
            metadata={"old_role": old_role, "new_role": role},
        )
        await self.user_repo.session.commit()
        await self.user_repo.session.refresh(user)
        return user

    async def reset_password(self, *, actor: User, user_id: uuid.UUID) -> tuple[User, str]:
        """
        Generates and sets a new temporary password, returned in
        plaintext to the caller exactly once (never stored, never
        logged -- see the audit entry below, which deliberately omits
        it from metadata). See schemas.user.ResetPasswordResponse for
        why this is admin-relayed rather than emailed.
        """
        user = await self._get_or_404(user_id)

        temporary_password = secrets.token_urlsafe(16)
        user.password_hash = hash_password(temporary_password)
        # Admin chose this password, not the account holder -- force a
        # change before the account can be used for anything else
        # (IAM_AND_RBAC.md §3a, enforced in get_current_user).
        user.must_change_password = True
        await self.user_repo.session.flush()
        await self._log(actor=actor, action=AuditAction.USER_PASSWORD_RESET, target_user=user)
        await self.user_repo.session.commit()
        await self.user_repo.session.refresh(user)
        return user, temporary_password

    async def update_profile(
        self, *, actor: User, user_id: uuid.UUID, email: str | None, full_name: str | None
    ) -> User:
        user = await self._get_or_404(user_id)

        if email is not None and email != user.email:
            existing = await self.user_repo.get_by_email(email)
            if existing is not None and existing.id != user.id:
                raise ConflictError(f"Email '{email}' is already registered.")
            user.email = email
        if full_name is not None:
            user.full_name = full_name

        await self.user_repo.session.flush()
        await self._log(actor=actor, action=AuditAction.USER_PROFILE_UPDATED, target_user=user)
        await self.user_repo.session.commit()
        await self.user_repo.session.refresh(user)
        return user

    async def _get_or_404(self, user_id: uuid.UUID) -> User:
        user = await self.user_repo.get_by_id(user_id)
        if user is None:
            raise NotFoundError("User not found.")
        return user

    async def _guard_last_super_admin(self, user: User, *, action: str) -> None:
        if user.role != "super_admin" or not user.is_active:
            return
        remaining = await self.user_repo.count_active_super_admins(excluding_user_id=user.id)
        if remaining == 0:
            raise ConflictError(
                f"Cannot {action} the last remaining active Super Admin -- doing so "
                "would leave no account able to manage users."
            )

    @staticmethod
    def _validate_role(role: str) -> None:
        if role not in VALID_ROLE_VALUES:
            raise ValidationAppException(
                f"'{role}' is not a valid role. Must be one of: {', '.join(VALID_ROLE_VALUES)}.",
                details=[{"field": "role", "issue": "invalid_choice"}],
            )

    async def _log(
        self,
        *,
        actor: User,
        action: AuditAction,
        target_user: User | None,
        metadata: dict | None = None,
    ) -> None:
        await self.audit_log_repo.add(
            AuditLog(
                actor_user_id=actor.id,
                action=action.value,
                target_user_id=target_user.id if target_user is not None else None,
                event_metadata=metadata,
            )
        )
