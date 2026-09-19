"""
Password strength policy -- the single place every user-chosen-password
entry point (registration, change-password, reset-password, and admin
account creation) validates against. Deliberately NOT applied to
`UserManagementService.reset_password`'s admin-generated temporary
password: that's `secrets.token_urlsafe(16)`, not user input, and is
already far stronger than anything this policy would require.

Kept as one small, dependency-free module (no external "zxcvbn"-style
package) so `PASSWORD_MIN_LENGTH`/`PASSWORD_MAX_LENGTH` in Settings and
the character-class/common-password rules below are the complete,
readable, auditable policy -- not a black-box score from a library.
"""

from __future__ import annotations

from app.config.settings import Settings
from app.core.exceptions import ValidationAppException

# Deliberately small and readable, not an imported 10k-line breach corpus:
# this catches the handful of passwords someone would type as a first
# guess (including ones that would otherwise pass every character-class
# rule below, e.g. "Password123!"). It is a floor, not a replacement for
# a real breached-password-list check (which would need a network call
# or a large bundled corpus -- out of scope for this pass, noted in
# TRANSFER_PACKAGE.md as a reasonable future enhancement).
_COMMON_WEAK_PASSWORDS = frozenset(
    {
        "password", "password1", "password123", "password1!", "password123!",
        "12345678", "123456789", "1234567890",
        "qwertyuiop", "qwerty123", "letmein123",
        "iloveyou1", "welcome123", "admin1234", "changeme1",
        "correct-horse-battery-staple",  # this codebase's own docs/test fixture example
    }
)


def validate_password_strength(password: str, *, settings: Settings) -> None:
    """
    Raises `ValidationAppException` (422, matching every other
    domain-validation failure in this codebase) with one entry in
    `details` per failed rule, so the frontend can highlight every
    unmet requirement at once rather than one at a time.
    """
    issues: list[dict[str, str]] = []

    if len(password) < settings.PASSWORD_MIN_LENGTH:
        issues.append({"field": "password", "issue": f"min_length_{settings.PASSWORD_MIN_LENGTH}"})
    if len(password) > settings.PASSWORD_MAX_LENGTH:
        issues.append({"field": "password", "issue": f"max_length_{settings.PASSWORD_MAX_LENGTH}"})
    if not any(c.isupper() for c in password):
        issues.append({"field": "password", "issue": "requires_uppercase"})
    if not any(c.islower() for c in password):
        issues.append({"field": "password", "issue": "requires_lowercase"})
    if not any(c.isdigit() for c in password):
        issues.append({"field": "password", "issue": "requires_number"})
    if not any(not c.isalnum() for c in password):
        issues.append({"field": "password", "issue": "requires_special_character"})
    if password.lower() in _COMMON_WEAK_PASSWORDS:
        issues.append({"field": "password", "issue": "too_common"})
    if password != password.strip():
        issues.append({"field": "password", "issue": "leading_or_trailing_whitespace"})

    if issues:
        raise ValidationAppException(
            "Password does not meet the minimum security requirements.",
            error_code="WEAK_PASSWORD",
            details=issues,
        )


# --- Frontend contract -----------------------------------------------------
# GET /auth/password-policy exposes exactly these numbers/rule names so the
# registration/change-password/reset-password forms render a live checklist
# ("8/12 characters", "needs a number", ...) without duplicating the literal
# thresholds in two places. See app/schemas/auth.py PasswordPolicyResponse
# and app/api/v1/auth.py's password-policy route.
RULE_NAMES: tuple[str, ...] = (
    "min_length",
    "max_length",
    "requires_uppercase",
    "requires_lowercase",
    "requires_number",
    "requires_special_character",
    "not_common",
)
