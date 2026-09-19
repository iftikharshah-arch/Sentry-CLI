"""
Auth routes -- POST /api/v1/auth/{login,refresh,logout,register,
change-password,forgot-password,reset-password}, GET /api/v1/auth/me,
plus self-service profile (PATCH /profile) and session management
(GET/DELETE /sessions).

Endpoint paths, request/response shapes, and status codes for
login/refresh/logout/me/change-password match API_CONTRACTS.md §1
exactly. That document is the binding contract; any deviation needed
during implementation must be flagged, not silently changed. Every
other route below is a Phase 2 addition (Identity/Auth expansion,
feature spec) layered on top without touching any of those five.
"""

import uuid

from fastapi import APIRouter, Cookie, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.settings import Settings, get_settings
from app.core.exceptions import AuthenticationError
from app.core.rate_limit import (
    rate_limit_change_password,
    rate_limit_login,
    rate_limit_login_username,
    rate_limit_refresh,
)
from app.db.session import get_db_session
from app.models.user import User
from app.repositories.account_token_repository import AccountTokenRepository
from app.repositories.audit_log_repository import AuditLogRepository
from app.repositories.password_history_repository import PasswordHistoryRepository
from app.repositories.refresh_token_repository import RefreshTokenRepository
from app.repositories.user_repository import UserRepository
from app.schemas.auth import (
    ChangePasswordRequest,
    CurrentUserResponse,
    ForgotPasswordRequest,
    ForgotPasswordResponse,
    LoginRequest,
    ProfilePasswordPolicyResponse,
    ProfileUpdateRequest,
    RegisterRequest,
    RegisterResponse,
    ResetPasswordRequest,
    SessionResponse,
    TokenResponse,
)
from app.security.dependencies import get_current_subject, get_current_user, get_current_user_allow_password_change_pending
from app.services.auth_service import AuthService
from app.services.notifications.email_provider import build_email_provider

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE_NAME = "refresh_token"
_REFRESH_COOKIE_PATH = "/api/v1/auth"


def get_auth_service(session: AsyncSession = Depends(get_db_session)) -> AuthService:
    return AuthService(
        user_repo=UserRepository(session),
        refresh_token_repo=RefreshTokenRepository(session),
        audit_log_repo=AuditLogRepository(session),
        account_token_repo=AccountTokenRepository(session),
        password_history_repo=PasswordHistoryRepository(session),
        email_provider=build_email_provider(get_settings()),
    )


def _set_refresh_cookie(response: Response, raw_refresh_token: str, *, max_age_seconds: int | None) -> None:
    """
    `max_age_seconds=None` sets a session cookie (no Max-Age/Expires
    attribute at all) -- the browser drops it when the browser closes.
    This is what "Remember Me" unchecked means (feature spec §4):
    the server-side token itself also has a shorter lifetime in that
    case (see AuthService._issue_token_pair), so even a browser that
    doesn't actually clear session cookies on close (some don't, by
    user configuration) can't outlive it by much.
    """
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=raw_refresh_token,
        httponly=True,
        secure=True,
        samesite="strict",
        max_age=max_age_seconds,
        path=_REFRESH_COOKIE_PATH,
    )


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_login)],
    summary="Log in",
    description=(
        "Authenticates with username OR email plus password. Returns a short-lived access "
        "token in the response body and sets a refresh token as an httpOnly cookie (scoped to "
        "`/api/v1/auth`) -- 7 days if `remember_me` is true (default), otherwise a "
        "browser-session cookie backed by a short-lived server-side token. Rate-limited per "
        "client IP (ThreatModel.md brute-force mitigation); repeated failures against one "
        "account also trigger a separate, progressively longer account lockout regardless of IP."
    ),
    responses={
        401: {"description": "Invalid username/email or password, or the account is locked/disabled."},
        429: {"description": "Too many login attempts from this client."},
    },
)
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    auth_service: AuthService = Depends(get_auth_service),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    # SEC-004 (Claude D): IP-keyed rate_limit_login (route dependency,
    # above) doesn't slow a distributed attacker; this second,
    # username-keyed tier catches that case. Called explicitly here
    # rather than as a route dependency because the username lives in
    # the request body, not something a dependency can see pre-parse.
    rate_limit_login_username(body.username)

    token_pair = await auth_service.authenticate(
        body.username,
        body.password,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        remember_me=body.remember_me,
    )
    max_age = token_pair.refresh_token_expires_in_seconds if body.remember_me else None
    _set_refresh_cookie(response, token_pair.refresh_token, max_age_seconds=max_age)
    return TokenResponse(access_token=token_pair.access_token, expires_in=token_pair.expires_in)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate refresh token, issue new access token",
    description=(
        "Reads the refresh token from the httpOnly cookie (no request body). "
        "The old refresh token is revoked and a new one issued (rotation, "
        "per the auth ADR) -- reusing an already-rotated token is rejected. "
        "Rate-limited per client IP (SEC-002) -- more leniently than login, "
        "since a legitimate SPA calls this routinely via a 401-retry interceptor."
    ),
    responses={
        401: {"description": "Refresh token missing, expired, or already revoked."},
        429: {"description": "Too many refresh attempts from this client."},
    },
    dependencies=[Depends(rate_limit_refresh)],
)
async def refresh(
    request: Request,
    response: Response,
    refresh_token: str | None = Cookie(default=None),
    auth_service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    if refresh_token is None:
        raise AuthenticationError("Refresh token is missing.")

    token_pair = await auth_service.refresh(
        refresh_token,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    # Rotated token keeps its predecessor's cookie class (see
    # AuthService.refresh's docstring) -- a session cookie stays a
    # session cookie across rotation, a persistent one stays persistent.
    max_age = token_pair.refresh_token_expires_in_seconds if token_pair.remember_me else None
    _set_refresh_cookie(response, token_pair.refresh_token, max_age_seconds=max_age)
    return TokenResponse(access_token=token_pair.access_token, expires_in=token_pair.expires_in)


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Log out",
    description="Revokes the current refresh token and clears the cookie. Idempotent -- safe to call with no active session.",
)
async def logout(
    response: Response,
    refresh_token: str | None = Cookie(default=None),
    auth_service: AuthService = Depends(get_auth_service),
) -> None:
    if refresh_token is not None:
        await auth_service.logout(refresh_token)
    response.delete_cookie(key=REFRESH_COOKIE_NAME, path=_REFRESH_COOKIE_PATH)


@router.get(
    "/me",
    response_model=CurrentUserResponse,
    summary="Get current user",
    responses={401: {"description": "Missing, invalid, or expired access token."}},
)
async def get_me(
    subject: str = Depends(get_current_subject),
    auth_service: AuthService = Depends(get_auth_service),
) -> CurrentUserResponse:
    user = await auth_service.get_user_by_id(uuid.UUID(subject))
    if user is None:
        raise AuthenticationError("User no longer exists.")
    return CurrentUserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        must_change_password=user.must_change_password,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
        pending_email=user.pending_email,
    )


@router.post(
    "/change-password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Change your own password",
    description=(
        "Self-service password change (IAM_AND_RBAC.md §3a/§6). Requires the current "
        "password, rejects reuse of the current password or any of your last "
        "PASSWORD_HISTORY_SIZE passwords, and enforces the password policy "
        "(GET /auth/password-policy). On success, every refresh token for this account is "
        "revoked -- all other logged-in sessions are forced to re-authenticate. Deliberately "
        "reachable even when the caller's must_change_password flag is set -- "
        "otherwise a user forced to change their password could never reach the "
        "one route that clears it."
    ),
    responses={
        401: {"description": "Missing/invalid access token, or current_password is incorrect."},
        422: {"description": "new_password does not meet the password policy, or reuses a recent password."},
        429: {"description": "Too many attempts for this account."},
    },
)
async def change_password(
    body: ChangePasswordRequest,
    request: Request,
    user: User = Depends(get_current_user_allow_password_change_pending),
    auth_service: AuthService = Depends(get_auth_service),
) -> None:
    rate_limit_change_password(str(user.id))
    await auth_service.change_password(
        user,
        current_password=body.current_password,
        new_password=body.new_password,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )


# --- Registration ------------------------------------------------------------


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_login)],
    summary="Self-register a new standard-user account",
    description=(
        "Public registration -- no authentication required. Always creates a "
        "Role.STANDARD_USER account; there is no field on this request that can choose a "
        "different role (an admin creating a privileged user must use POST /users instead, "
        "which requires Permission.MANAGE_USERS). Rate-limited by the same per-IP limiter as "
        "login, to blunt automated mass-account-creation."
    ),
    responses={
        403: {"description": "Public registration is disabled on this deployment (REGISTRATION_ENABLED=false)."},
        409: {"description": "Username or email already registered."},
        422: {"description": "Password does not meet the password policy, or confirm_password does not match."},
    },
)
async def register(
    body: RegisterRequest,
    request: Request,
    auth_service: AuthService = Depends(get_auth_service),
    settings: Settings = Depends(get_settings),
) -> RegisterResponse:
    if not settings.REGISTRATION_ENABLED:
        from app.core.exceptions import AuthorizationError

        raise AuthorizationError("Public registration is currently disabled.")

    user = await auth_service.register(
        username=body.username,
        email=body.email,
        password=body.password,
        full_name=body.full_name,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return RegisterResponse(id=user.id, username=user.username, email=user.email, role=user.role)


# --- Forgot / reset password ---------------------------------------------------


@router.post(
    "/forgot-password",
    response_model=ForgotPasswordResponse,
    dependencies=[Depends(rate_limit_login)],
    summary="Request a password reset link",
    description=(
        "Always returns the same 200 response whether or not `identifier` matches a real, "
        "active account -- this prevents using this endpoint to enumerate valid usernames/emails. "
        "If it does match, a single-use, time-limited reset token is generated and emailed via "
        "the configured email provider (console/mock by default -- see "
        "backend/docs/AUTHENTICATION.md)."
    ),
)
async def forgot_password(
    body: ForgotPasswordRequest,
    request: Request,
    auth_service: AuthService = Depends(get_auth_service),
) -> ForgotPasswordResponse:
    await auth_service.request_password_reset(
        body.identifier,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return ForgotPasswordResponse()


@router.post(
    "/reset-password",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(rate_limit_login)],
    summary="Complete a password reset",
    description=(
        "Consumes a single-use reset token (from the emailed link) and sets a new password. "
        "The token is invalidated immediately whether this call succeeds or fails validation, "
        "and every existing session for the account is revoked on success."
    ),
    responses={
        401: {"description": "Token is invalid, expired, or already used."},
        422: {"description": "new_password does not meet the password policy, reuses a recent password, or confirm_password does not match."},
    },
)
async def reset_password(
    body: ResetPasswordRequest,
    request: Request,
    auth_service: AuthService = Depends(get_auth_service),
) -> None:
    await auth_service.reset_password(
        body.token,
        body.new_password,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )


@router.get(
    "/password-policy",
    response_model=ProfilePasswordPolicyResponse,
    summary="Get the current password policy",
    description="Lets the registration/change-password/reset-password forms render a live requirements checklist without hardcoding thresholds twice.",
)
async def get_password_policy(settings: Settings = Depends(get_settings)) -> ProfilePasswordPolicyResponse:
    return ProfilePasswordPolicyResponse(min_length=settings.PASSWORD_MIN_LENGTH, max_length=settings.PASSWORD_MAX_LENGTH)


# --- Email verification (email-change confirmation) ---------------------------


@router.post(
    "/verify-email",
    response_model=CurrentUserResponse,
    summary="Confirm a pending email change",
    description="Consumes the single-use token emailed to the new address (PATCH /auth/profile) and finalizes the email change.",
    responses={401: {"description": "Token is invalid, expired, already used, or no longer matches a pending change."}},
)
async def verify_email(
    token: str = Query(...),
    auth_service: AuthService = Depends(get_auth_service),
) -> CurrentUserResponse:
    user = await auth_service.confirm_email_change(token)
    return CurrentUserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        must_change_password=user.must_change_password,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
        pending_email=user.pending_email,
    )


# --- Self-service profile -----------------------------------------------------


@router.patch(
    "/profile",
    response_model=CurrentUserResponse,
    summary="Update your own profile",
    description=(
        "Self-service, distinct from the admin-only PATCH /users/{id}. `full_name` applies "
        "immediately. `email` never writes directly -- it starts a verification flow: a token "
        "is emailed to the NEW address, and the change only takes effect once that link is "
        "used (POST /auth/verify-email). Until then, GET /auth/me's `pending_email` reflects "
        "the requested-but-unconfirmed address."
    ),
    responses={409: {"description": "Requested email is already registered to another account."}},
)
async def update_profile(
    body: ProfileUpdateRequest,
    user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
) -> CurrentUserResponse:
    updated = await auth_service.update_own_profile(user, full_name=body.full_name, email=body.email)
    return CurrentUserResponse(
        id=updated.id,
        username=updated.username,
        email=updated.email,
        full_name=updated.full_name,
        role=updated.role,
        is_active=updated.is_active,
        must_change_password=updated.must_change_password,
        created_at=updated.created_at,
        last_login_at=updated.last_login_at,
        pending_email=updated.pending_email,
    )


# --- Session management --------------------------------------------------------


@router.get(
    "/sessions",
    response_model=list[SessionResponse],
    summary="List your active sessions",
    description=(
        "A refresh token *is* a session in this architecture (ADR-0004) -- this lists every "
        "non-revoked, non-expired one for the caller, newest first, flagging which one belongs "
        "to the request making this call."
    ),
)
async def list_sessions(
    request: Request,
    user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
    current_refresh_token: str | None = Cookie(default=None, alias=REFRESH_COOKIE_NAME),
) -> list[SessionResponse]:
    sessions = await auth_service.list_sessions(user, current_raw_refresh_token=current_refresh_token)
    return [
        SessionResponse(
            id=s.id,
            ip_address=s.ip_address,
            user_agent=s.user_agent,
            created_at=s.created_at,
            last_used_at=s.last_used_at,
            expires_at=s.expires_at,
            is_current=is_current,
        )
        for s, is_current in sessions
    ]


@router.delete(
    "/sessions/{session_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Log out a specific session",
    responses={404: {"description": "Session not found, already revoked/expired, or not owned by the caller."}},
)
async def revoke_session(
    session_id: uuid.UUID,
    request: Request,
    user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
) -> None:
    await auth_service.revoke_session(
        user, session_id, ip_address=request.client.host if request.client else None, user_agent=request.headers.get("user-agent")
    )


@router.post(
    "/sessions/logout-all",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Log out every session, including this one",
    description="Revokes every refresh token for the caller. The current access token remains valid until it naturally expires (≤15 minutes) since access tokens are stateless JWTs, not tracked server-side.",
)
async def logout_all_sessions(
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
) -> None:
    await auth_service.revoke_all_sessions(
        user, ip_address=request.client.host if request.client else None, user_agent=request.headers.get("user-agent")
    )
    response.delete_cookie(key=REFRESH_COOKIE_NAME, path=_REFRESH_COOKIE_PATH)
