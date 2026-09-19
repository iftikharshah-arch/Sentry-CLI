"""
User management schemas -- IAM_AND_RBAC.md §3 is the binding contract
for these shapes, the same way API_CONTRACTS.md is for the rest of
the API. Field names/types here must stay in sync with that doc.
"""

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator

from app.config.settings import get_settings
from app.security.password_policy import validate_password_strength
from app.security.roles import VALID_ROLE_VALUES


class UserResponse(BaseModel):
    id: uuid.UUID
    username: str
    email: EmailStr
    full_name: str | None
    role: str
    is_active: bool
    must_change_password: bool
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: EmailStr
    password: str = Field(min_length=12, max_length=255)
    full_name: str | None = Field(default=None, max_length=255)
    role: str = Field(description=f"One of: {', '.join(VALID_ROLE_VALUES)}")

    @field_validator("password")
    @classmethod
    def _password_meets_policy(cls, v: str) -> str:
        # Same policy as self-registration/change-password/reset-password
        # (app.security.password_policy) -- an admin choosing an initial
        # password for a privileged account should be held to the same
        # floor as a user choosing their own. Raises ValidationAppException
        # (422, matching this codebase's existing domain-validation shape)
        # rather than a plain pydantic ValueError, since the failure needs
        # to carry the same {field, issue}-per-rule `details` list every
        # other password-policy rejection does.
        validate_password_strength(v, settings=get_settings())
        return v


class UserUpdateRequest(BaseModel):
    """Profile-only update -- role, activation, and password each have
    their own dedicated endpoint (IAM_AND_RBAC.md §3), since each
    carries different permission requirements and audit semantics from
    a plain profile edit."""

    email: EmailStr | None = None
    full_name: str | None = Field(default=None, max_length=255)


class AssignRoleRequest(BaseModel):
    role: str = Field(description=f"One of: {', '.join(VALID_ROLE_VALUES)}")


class ResetPasswordResponse(BaseModel):
    """
    No email/notification service exists in this stack (checked --
    nothing under app/services sends mail), so "Reset Password" issues
    a one-time temporary password back to the calling admin, who is
    responsible for relaying it out-of-band. `must_change_password` is
    always true in this response -- reset always sets the flag on the
    user (migration 0005_must_change_password) -- and is now actually
    enforced: the user is blocked from every route except
    `/auth/change-password` until they clear it themselves
    (app.security.dependencies.get_current_user, IAM_AND_RBAC.md §3a).
    """

    user_id: uuid.UUID
    temporary_password: str
    must_change_password: bool = True
