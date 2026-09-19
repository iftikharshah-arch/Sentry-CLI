"""
Auth service.

Business logic for login/refresh/logout/change-password (API_CONTRACTS.md
§1, DATABASE_SCHEMA.md §3: users, refresh_tokens) plus the Phase 2
Identity/Auth expansion: registration, forgot/reset password, account
lockout, and session management. Per ARCHITECTURE.md §1, this is where
business logic lives -- it talks to repositories only, never to
SQLAlchemy directly.

Every mutating method commits at the end (not just flush) -- get_db_session
(app/db/session.py) has no auto-commit, so without an explicit commit here
a write would be rolled back when the request-scoped session closes. Same
convention as UserManagementService.
"""

import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.config.settings import Settings, get_settings
from app.core.exceptions import AuthenticationError, ConflictError, NotFoundError, ValidationAppException
from app.models.account_token import AccountTokenPurpose
from app.models.audit_log import AuditLog
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.account_token_repository import AccountTokenRepository
from app.repositories.audit_log_repository import AuditLogRepository
from app.repositories.password_history_repository import PasswordHistoryRepository
from app.repositories.refresh_token_repository import RefreshTokenRepository, hash_token
from app.repositories.user_repository import UserRepository
from app.security.audit_actions import AuditAction
from app.security.password_policy import validate_password_strength
from app.security.passwords import DUMMY_HASH_FOR_TIMING_SAFETY, hash_password, verify_password
from app.security.roles import Role
from app.security.tokens import create_access_token
from app.services.notifications.email_provider import EmailProvider, build_email_provider


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    refresh_token: str  # raw value -- caller sets this as an httpOnly cookie, never returns it in JSON
    expires_in: int
    refresh_token_expires_in_seconds: int
    remember_me: bool


class AuthService:
    def __init__(
        self,
        user_repo: UserRepository,
        refresh_token_repo: RefreshTokenRepository,
        audit_log_repo: AuditLogRepository | None = None,
        account_token_repo: AccountTokenRepository | None = None,
        password_history_repo: PasswordHistoryRepository | None = None,
        email_provider: EmailProvider | None = None,
    ) -> None:
        self.user_repo = user_repo
        self.refresh_token_repo = refresh_token_repo
        # Optional-with-default rather than required: several call sites
        # (existing tests, any future lightweight usage) only need
        # login/refresh/logout and shouldn't be forced to wire audit/email
        # infrastructure just to construct this service. Every route that
        # DOES need audit logging (auth.py's get_auth_service) passes a
        # real AuditLogRepository explicitly.
        self.audit_log_repo = audit_log_repo
        self.account_token_repo = account_token_repo
        self.password_history_repo = password_history_repo
        self._email_provider = email_provider

    # --- Login / token lifecycle --------------------------------------------

    async def authenticate(
        self,
        identifier: str,
        password: str,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        remember_me: bool = True,
    ) -> TokenPair:
        settings = get_settings()
        user = await self.user_repo.get_by_username_or_email(identifier)

        # KI-002: always run verify_password, even when no such user
        # exists, against a fixed dummy hash in that case -- so the
        # response *time* doesn't leak whether the identifier is real,
        # independent of the response body (already correctly identical
        # either way, see the message below).
        password_hash = user.password_hash if user is not None else DUMMY_HASH_FOR_TIMING_SAFETY
        password_ok = verify_password(password, password_hash)

        if user is not None and self._is_locked(user):
            await self._log(action=AuditAction.AUTH_LOGIN_REJECTED_LOCKED, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent)
            await self._commit()
            raise AuthenticationError(
                "This account is temporarily locked due to repeated failed login attempts. Try again later.",
                error_code="ACCOUNT_LOCKED",
            )

        if user is None or not password_ok:
            if user is not None:
                await self._register_failed_login(user, settings=settings)
                await self._log(action=AuditAction.AUTH_LOGIN_FAILED, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent)
            else:
                await self._log(action=AuditAction.AUTH_LOGIN_FAILED, actor_user_id=None, ip_address=ip_address, user_agent=user_agent, metadata={"identifier": identifier})
            await self._commit()
            # Deliberately identical error for "no such user", "wrong
            # password" -- do not leak which one it was.
            raise AuthenticationError("Invalid username or password.")

        if not user.is_active:
            await self._log(action=AuditAction.AUTH_LOGIN_REJECTED_INACTIVE, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent)
            await self._commit()
            # Same message as "no such user" / "wrong password" -- a
            # disabled account must not be distinguishable from either.
            raise AuthenticationError("Invalid username or password.")

        # Success: clear any lockout/failure counter, record login, issue tokens.
        user.failed_login_count = 0
        user.locked_until = None
        await self.user_repo.mark_login(user)
        await self._log(action=AuditAction.AUTH_LOGIN_SUCCEEDED, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent)
        pair = await self._issue_token_pair(user, ip_address=ip_address, user_agent=user_agent, remember_me=remember_me)
        await self._commit()
        return pair

    async def refresh(self, raw_refresh_token: str, *, ip_address: str | None = None, user_agent: str | None = None) -> TokenPair:
        token = await self.refresh_token_repo.get_valid_by_raw_token(raw_refresh_token)
        if token is None:
            # KI-003: an already-revoked token being presented again is
            # a distinct, meaningful signal from "never existed" or
            # "expired" -- it means someone has a copy of a token the
            # legitimate user has already rotated past (ADR-0004).
            # Revoke every session for that user before rejecting, on
            # the assumption this is a stolen-and-replayed token, not
            # just a stale browser tab.
            stale = await self.refresh_token_repo.get_by_raw_token_regardless_of_validity(raw_refresh_token)
            if stale is not None and stale.revoked:
                await self.refresh_token_repo.revoke_all_for_user(stale.user_id)
                await self._commit()
            raise AuthenticationError("Refresh token is invalid or expired.")

        user = await self.user_repo.get_by_id(token.user_id)
        if user is None or not user.is_active:
            raise AuthenticationError("Refresh token is invalid or expired.")

        # Rotation per ADR-0004: old token revoked, new one issued.
        # remember_me is not carried on the token row itself; a rotated
        # token keeps the same 7-day/session-cookie *class* its
        # predecessor had by reusing that token's own remaining lifetime
        # class -- simplest correct behavior is to treat every refresh as
        # remember_me=True (the common case) unless the original session
        # was clearly short-lived (expires_at within one REMEMBER_ME_FALSE
        # window of creation).
        settings = get_settings()
        original_remember_me = (token.expires_at - token.created_at) > timedelta(
            hours=settings.REMEMBER_ME_FALSE_REFRESH_TOKEN_HOURS
        )
        await self.refresh_token_repo.revoke(token)
        pair = await self._issue_token_pair(user, ip_address=ip_address, user_agent=user_agent, remember_me=original_remember_me)
        await self._commit()
        return pair

    async def logout(self, raw_refresh_token: str) -> None:
        token = await self.refresh_token_repo.get_valid_by_raw_token(raw_refresh_token)
        if token is not None:
            await self.refresh_token_repo.revoke(token)
            await self._commit()

    async def get_user_by_id(self, user_id: uuid.UUID) -> User | None:
        return await self.user_repo.get_by_id(user_id)

    # --- Change password (authenticated) ------------------------------------

    async def change_password(
        self,
        user: User,
        *,
        current_password: str,
        new_password: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        settings = get_settings()

        if not verify_password(current_password, user.password_hash):
            await self._log(action=AuditAction.AUTH_PASSWORD_CHANGE_FAILED, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent)
            await self._commit()
            raise AuthenticationError("Current password is incorrect.")

        if verify_password(new_password, user.password_hash):
            raise ValidationAppException(
                "New password must be different from your current password.",
                error_code="PASSWORD_REUSE",
                details=[{"field": "new_password", "issue": "same_as_current"}],
            )

        validate_password_strength(new_password, settings=settings)

        if self.password_history_repo is not None and await self.password_history_repo.is_reused(
            user.id, candidate_password=new_password, history_size=settings.PASSWORD_HISTORY_SIZE
        ):
            raise ValidationAppException(
                "You cannot reuse one of your recent passwords.",
                error_code="PASSWORD_REUSE",
                details=[{"field": "new_password", "issue": "recently_used"}],
            )

        if self.password_history_repo is not None:
            await self.password_history_repo.record(user.id, password_hash=user.password_hash, keep=settings.PASSWORD_HISTORY_SIZE)

        user.password_hash = hash_password(new_password)
        user.must_change_password = False
        await self.user_repo.session.flush()

        # Force every other session to re-authenticate -- feature spec §6.
        await self.refresh_token_repo.revoke_all_for_user(user.id)
        await self._log(action=AuditAction.USER_PASSWORD_CHANGED, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent)
        await self._commit()

    # --- Registration --------------------------------------------------------

    async def register(
        self,
        *,
        username: str,
        email: str,
        password: str,
        full_name: str | None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> User:
        settings = get_settings()
        validate_password_strength(password, settings=settings)

        if await self.user_repo.get_by_username(username) is not None:
            raise ConflictError(f"Username '{username}' is already taken.")
        if await self.user_repo.get_by_email(email) is not None:
            raise ConflictError(f"Email '{email}' is already registered.")

        user = User(
            username=username,
            email=email,
            full_name=full_name,
            password_hash=hash_password(password),
            # Feature spec §1: public registration ALWAYS creates a
            # standard user. Nothing in RegisterRequest can override this.
            role=Role.STANDARD_USER.value,
            # The user chose this password themselves -- unlike admin-created
            # accounts, there is no forced change on first use.
            must_change_password=False,
        )
        await self.user_repo.add(user)
        if self.password_history_repo is not None:
            await self.password_history_repo.record(user.id, password_hash=user.password_hash, keep=settings.PASSWORD_HISTORY_SIZE)
        await self._log(action=AuditAction.AUTH_REGISTERED, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent)
        await self._commit()
        await self.user_repo.session.refresh(user)
        return user

    # --- Forgot / reset password ----------------------------------------------

    async def request_password_reset(
        self, identifier: str, *, ip_address: str | None = None, user_agent: str | None = None
    ) -> None:
        """
        Always succeeds from the caller's point of view regardless of
        whether `identifier` matched an account (see
        ForgotPasswordResponse's docstring) -- this method itself never
        raises for "not found", it simply does nothing further in that
        case.
        """
        user = await self.user_repo.get_by_username_or_email(identifier)
        if user is None or not user.is_active:
            # No audit entry keyed to a real user for a non-match --
            # nothing happened to log against; a generic unmatched
            # attempt isn't a security event worth an audit row the way
            # a *failed login against a real account* is.
            return

        settings = get_settings()
        if self.account_token_repo is None:
            raise RuntimeError("AuthService.request_password_reset requires account_token_repo")

        # Invalidate any previously issued, still-unused reset token for
        # this user -- only the newest link should ever work.
        await self.account_token_repo.invalidate_all_for_user(user.id, purpose=AccountTokenPurpose.PASSWORD_RESET)
        _token, raw_token = await self.account_token_repo.create(
            user_id=user.id,
            purpose=AccountTokenPurpose.PASSWORD_RESET,
            ttl_minutes=settings.PASSWORD_RESET_TOKEN_TTL_MINUTES,
        )

        reset_link = f"{settings.FRONTEND_BASE_URL.rstrip('/')}/reset-password?token={raw_token}"
        if self._email_provider is not None:
            await self._email_provider.send(
                to=user.email,
                subject="Reset your password",
                body=(
                    f"We received a request to reset your password.\n\n"
                    f"Reset it here (expires in {settings.PASSWORD_RESET_TOKEN_TTL_MINUTES} minutes, "
                    f"single use): {reset_link}\n\n"
                    "If you didn't request this, you can safely ignore this email."
                ),
            )

        await self._log(action=AuditAction.AUTH_PASSWORD_RESET_REQUESTED, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent)
        await self._commit()

    async def reset_password(
        self, raw_token: str, new_password: str, *, ip_address: str | None = None, user_agent: str | None = None
    ) -> None:
        if self.account_token_repo is None:
            raise RuntimeError("AuthService.reset_password requires account_token_repo")
        settings = get_settings()

        token = await self.account_token_repo.get_valid_by_raw_token(raw_token, purpose=AccountTokenPurpose.PASSWORD_RESET)
        if token is None:
            await self._log(action=AuditAction.AUTH_PASSWORD_RESET_FAILED, actor_user_id=None, ip_address=ip_address, user_agent=user_agent)
            await self._commit()
            raise AuthenticationError("This password reset link is invalid or has expired.", error_code="INVALID_RESET_TOKEN")

        user = await self.user_repo.get_by_id(token.user_id)
        if user is None or not user.is_active:
            raise AuthenticationError("This password reset link is invalid or has expired.", error_code="INVALID_RESET_TOKEN")

        validate_password_strength(new_password, settings=settings)
        if self.password_history_repo is not None and await self.password_history_repo.is_reused(
            user.id, candidate_password=new_password, history_size=settings.PASSWORD_HISTORY_SIZE
        ):
            raise ValidationAppException(
                "You cannot reuse one of your recent passwords.",
                error_code="PASSWORD_REUSE",
                details=[{"field": "new_password", "issue": "recently_used"}],
            )

        if self.password_history_repo is not None:
            await self.password_history_repo.record(user.id, password_hash=user.password_hash, keep=settings.PASSWORD_HISTORY_SIZE)

        user.password_hash = hash_password(new_password)
        user.must_change_password = False
        user.failed_login_count = 0
        user.locked_until = None
        await self.account_token_repo.mark_used(token)
        await self.user_repo.session.flush()

        # A password reset means "assume the old credential may be
        # compromised" -- every existing session must re-authenticate,
        # identical reasoning to change_password.
        await self.refresh_token_repo.revoke_all_for_user(user.id)
        await self._log(action=AuditAction.AUTH_PASSWORD_RESET_COMPLETED, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent)
        await self._commit()

    # --- Session management ----------------------------------------------------

    async def list_sessions(self, user: User, *, current_raw_refresh_token: str | None) -> list[tuple[RefreshToken, bool]]:
        current_hash = hash_token(current_raw_refresh_token) if current_raw_refresh_token else None
        sessions = await self.refresh_token_repo.list_active_for_user(user.id)
        return [(s, s.token_hash == current_hash) for s in sessions]

    async def revoke_session(self, user: User, session_id: uuid.UUID, *, ip_address: str | None = None, user_agent: str | None = None) -> None:
        token = await self.refresh_token_repo.get_by_id_for_user(session_id, user_id=user.id)
        if token is None:
            raise NotFoundError("Session not found.")
        await self.refresh_token_repo.revoke(token)
        await self._log(action=AuditAction.AUTH_SESSION_REVOKED, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent, metadata={"session_id": str(session_id)})
        await self._commit()

    async def revoke_all_sessions(self, user: User, *, ip_address: str | None = None, user_agent: str | None = None) -> None:
        await self.refresh_token_repo.revoke_all_for_user(user.id)
        await self._log(action=AuditAction.AUTH_ALL_SESSIONS_REVOKED, actor_user_id=user.id, ip_address=ip_address, user_agent=user_agent)
        await self._commit()

    # --- Self-service profile ----------------------------------------------------

    async def update_own_profile(self, user: User, *, full_name: str | None, email: str | None) -> User:
        """
        Self-service profile update (PATCH /auth/profile). Unlike
        UserManagementService.update_profile (admin acting on someone
        else), an email change here never writes `users.email` directly
        -- it starts a verification flow instead (see
        request_email_change). `full_name` has no such concern and
        applies immediately.
        """
        if full_name is not None:
            user.full_name = full_name
        await self.user_repo.session.flush()
        await self._log(action=AuditAction.USER_PROFILE_UPDATED, actor_user_id=user.id)
        await self._commit()

        if email is not None and email != user.email:
            await self.request_email_change(user, new_email=email)
            await self.user_repo.session.refresh(user)

        return user

    async def request_email_change(self, user: User, *, new_email: str) -> None:
        if self.account_token_repo is None:
            raise RuntimeError("AuthService.request_email_change requires account_token_repo")

        if new_email == user.email:
            return
        existing = await self.user_repo.get_by_email(new_email)
        if existing is not None and existing.id != user.id:
            raise ConflictError(f"Email '{new_email}' is already registered.")

        settings = get_settings()
        await self.account_token_repo.invalidate_all_for_user(user.id, purpose=AccountTokenPurpose.EMAIL_VERIFICATION)
        _token, raw_token = await self.account_token_repo.create(
            user_id=user.id,
            purpose=AccountTokenPurpose.EMAIL_VERIFICATION,
            ttl_minutes=settings.EMAIL_VERIFICATION_TOKEN_TTL_MINUTES,
            metadata={"new_email": new_email},
        )
        user.pending_email = new_email
        await self.user_repo.session.flush()

        verify_link = f"{settings.FRONTEND_BASE_URL.rstrip('/')}/verify-email?token={raw_token}"
        if self._email_provider is not None:
            await self._email_provider.send(
                to=new_email,
                subject="Verify your new email address",
                body=(
                    f"Confirm this address to finish updating your account email.\n\n"
                    f"Verify here (expires in {settings.EMAIL_VERIFICATION_TOKEN_TTL_MINUTES // 60}h, "
                    f"single use): {verify_link}"
                ),
            )
        await self._log(action=AuditAction.AUTH_EMAIL_CHANGE_REQUESTED, actor_user_id=user.id, metadata={"new_email": new_email})
        await self._commit()

    async def confirm_email_change(self, raw_token: str) -> User:
        if self.account_token_repo is None:
            raise RuntimeError("AuthService.confirm_email_change requires account_token_repo")

        token = await self.account_token_repo.get_valid_by_raw_token(raw_token, purpose=AccountTokenPurpose.EMAIL_VERIFICATION)
        if token is None:
            raise AuthenticationError("This email verification link is invalid or has expired.", error_code="INVALID_VERIFICATION_TOKEN")

        user = await self.user_repo.get_by_id(token.user_id)
        if user is None:
            raise AuthenticationError("This email verification link is invalid or has expired.", error_code="INVALID_VERIFICATION_TOKEN")

        new_email = (token.token_metadata or {}).get("new_email")
        if not new_email or new_email != user.pending_email:
            raise AuthenticationError("This email verification link no longer matches a pending change.", error_code="INVALID_VERIFICATION_TOKEN")

        existing = await self.user_repo.get_by_email(new_email)
        if existing is not None and existing.id != user.id:
            raise ConflictError(f"Email '{new_email}' is already registered.")

        user.email = new_email
        user.pending_email = None
        await self.account_token_repo.mark_used(token)
        await self.user_repo.session.flush()
        await self._log(action=AuditAction.AUTH_EMAIL_CHANGE_CONFIRMED, actor_user_id=user.id, metadata={"new_email": new_email})
        await self._commit()
        await self.user_repo.session.refresh(user)
        return user

    # --- internals -----------------------------------------------------------

    def _is_locked(self, user: User) -> bool:
        return user.locked_until is not None and user.locked_until > datetime.now(timezone.utc)

    async def _register_failed_login(self, user: User, *, settings: Settings) -> None:
        user.failed_login_count += 1
        if user.failed_login_count >= settings.ACCOUNT_LOCKOUT_THRESHOLD:
            # Progressive backoff: doubles for each failure past the
            # threshold, capped at ACCOUNT_LOCKOUT_MAX_SECONDS -- the 1st
            # lockout is the base duration, each subsequent consecutive
            # failure while still over-threshold roughly doubles it,
            # matching "Progressive backoff" (feature spec §9).
            over_threshold = user.failed_login_count - settings.ACCOUNT_LOCKOUT_THRESHOLD
            lockout_seconds = min(
                settings.ACCOUNT_LOCKOUT_BASE_SECONDS * (2**over_threshold),
                settings.ACCOUNT_LOCKOUT_MAX_SECONDS,
            )
            user.locked_until = datetime.now(timezone.utc) + timedelta(seconds=lockout_seconds)
            await self._log(action=AuditAction.AUTH_ACCOUNT_LOCKED, actor_user_id=user.id, metadata={"lockout_seconds": lockout_seconds})
        await self.user_repo.session.flush()

    async def _issue_token_pair(
        self, user: User, *, ip_address: str | None, user_agent: str | None, remember_me: bool
    ) -> TokenPair:
        settings = get_settings()
        access_token = create_access_token(subject=str(user.id))

        raw_refresh_token = secrets.token_urlsafe(48)
        refresh_lifetime = (
            timedelta(days=settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS)
            if remember_me
            else timedelta(hours=settings.REMEMBER_ME_FALSE_REFRESH_TOKEN_HOURS)
        )
        expires_at = datetime.now(timezone.utc) + refresh_lifetime

        await self.refresh_token_repo.add(
            RefreshToken(
                user_id=user.id,
                token_hash=hash_token(raw_refresh_token),
                expires_at=expires_at,
                revoked=False,
                ip_address=ip_address,
                user_agent=user_agent,
            )
        )

        return TokenPair(
            access_token=access_token,
            refresh_token=raw_refresh_token,
            expires_in=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            refresh_token_expires_in_seconds=int(refresh_lifetime.total_seconds()),
            remember_me=remember_me,
        )

    async def _log(
        self,
        *,
        action: AuditAction,
        actor_user_id: uuid.UUID | None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        metadata: dict | None = None,
    ) -> None:
        if self.audit_log_repo is None:
            return
        await self.audit_log_repo.add(
            AuditLog(
                actor_user_id=actor_user_id,
                action=action.value,
                ip_address=ip_address,
                user_agent=user_agent,
                event_metadata=metadata,
            )
        )

    async def _commit(self) -> None:
        await self.user_repo.session.commit()
