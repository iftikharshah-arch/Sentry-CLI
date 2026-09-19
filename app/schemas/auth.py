"""
Auth schemas -- field names/types match API_CONTRACTS.md §1 exactly for
every pre-existing field. This is a binding contract per that doc's
header; do not add or rename fields without flagging Claude A per the
doc's versioning note (§8). New schemas/fields below are Phase 2
additions (Identity/Auth expansion) -- purely additive, nothing
pre-existing was renamed or removed.
"""

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator


class LoginRequest(BaseModel):
    username: str
    password: str
    # Default True preserves the exact pre-existing behavior (a 7-day
    # persistent cookie) for any caller that doesn't send this field at
    # all -- e.g. an API client written against the contract before this
    # field existed. False issues a session-lifetime cookie instead
    # (see auth.py's _set_refresh_cookie).
    remember_me: bool = True


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class CurrentUserResponse(BaseModel):
    """
    GET /auth/me's response. `full_name`/`is_active`/`must_change_password`/
    `created_at`/`last_login_at`/`pending_email` are Phase 2 additions --
    auth.py's get_me handler was already constructing this with all but
    `created_at` before this pass, but the schema itself didn't declare
    those fields, so Pydantic silently dropped every one of them (BaseModel's
    default `extra="ignore"` behavior) and the client never actually
    received them despite the handler's evident intent. Declaring them
    here is what makes that pre-existing intent actually reach the wire.
    """

    id: uuid.UUID
    username: str
    email: EmailStr
    role: str
    full_name: str | None = None
    is_active: bool = True
    must_change_password: bool = False
    created_at: datetime | None = None
    last_login_at: datetime | None = None
    pending_email: str | None = None


class ChangePasswordRequest(BaseModel):
    """
    POST /auth/change-password. `current_password` is required per
    feature spec §6; `new_password` is validated against
    app.security.password_policy at the service layer (not here) so the
    422 error detail can enumerate every unmet rule at once via
    ValidationAppException.details, matching this codebase's existing
    validation-error shape rather than pydantic's own per-field format.
    """

    current_password: str
    new_password: str = Field(min_length=1, max_length=255)


# --- Registration -----------------------------------------------------------


class RegisterRequest(BaseModel):
    """
    POST /auth/register -- public self-registration. Deliberately has NO
    `role` field: feature spec §1 draws a hard line ("public registration
    creates standard users only"; only an authenticated admin via
    POST /users may choose a role), so there is nothing here a client
    could set to escalate the created account's privilege.
    """

    username: str = Field(min_length=3, max_length=64)
    email: EmailStr
    password: str = Field(min_length=1, max_length=255)
    confirm_password: str = Field(min_length=1, max_length=255)
    full_name: str | None = Field(default=None, max_length=255)

    @field_validator("username")
    @classmethod
    def _trim_username(cls, v: str) -> str:
        # Whitespace trimming (feature spec §10) -- " alice " and "alice"
        # must not be treated as distinct, available usernames.
        return v.strip()

    @field_validator("confirm_password")
    @classmethod
    def _passwords_must_match(cls, v: str, info) -> str:
        if "password" in info.data and v != info.data["password"]:
            raise ValueError("password and confirm_password do not match.")
        return v


class RegisterResponse(BaseModel):
    id: uuid.UUID
    username: str
    email: EmailStr
    role: str


# --- Forgot / Reset password -------------------------------------------------


class ForgotPasswordRequest(BaseModel):
    # Accepts username or email, matching login's identifier flexibility.
    identifier: str = Field(min_length=1, max_length=255)


class ForgotPasswordResponse(BaseModel):
    """
    Always the same message/shape whether or not `identifier` matched a
    real account (KI-002-style enumeration protection, same reasoning as
    AuthService.authenticate's identical invalid-credentials message) --
    the only observable difference an attacker could look for is an
    email actually arriving, which this response cannot reveal either
    way.
    """

    message: str = "If an account matches, password reset instructions have been sent."


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str = Field(min_length=1, max_length=255)
    confirm_password: str = Field(min_length=1, max_length=255)

    @field_validator("confirm_password")
    @classmethod
    def _passwords_must_match(cls, v: str, info) -> str:
        if "new_password" in info.data and v != info.data["new_password"]:
            raise ValueError("new_password and confirm_password do not match.")
        return v


# --- Sessions ----------------------------------------------------------------


class SessionResponse(BaseModel):
    id: uuid.UUID
    ip_address: str | None
    user_agent: str | None
    created_at: datetime
    last_used_at: datetime | None
    expires_at: datetime
    is_current: bool


# --- Self-service profile -----------------------------------------------------


class ProfileUpdateRequest(BaseModel):
    """
    PATCH /auth/profile -- self-service, distinct from the admin-only
    PATCH /users/{id} (app/api/v1/users.py). `email` here never writes
    directly to `users.email`; see AuthService.request_email_change --
    changing your own email goes through verification, unlike an admin
    editing someone else's profile directly.
    """

    full_name: str | None = Field(default=None, max_length=255)
    email: EmailStr | None = None


class ProfilePasswordPolicyResponse(BaseModel):
    min_length: int
    max_length: int
    requires_uppercase: bool = True
    requires_lowercase: bool = True
    requires_number: bool = True
    requires_special_character: bool = True
