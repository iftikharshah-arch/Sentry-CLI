"""
JWT helper utilities.

Generic token creation/verification only. No login/refresh ROUTES are
defined here (explicitly out of scope for this sprint) — this module
is the reusable primitive that a future auth service/route will call.

Token payload shape (`sub`, `exp`, `iat`, `type`) is a conventional
JWT default, not an approved API contract. Reconcile with Claude A's
auth design once published.
"""

from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any

import jwt
from jwt import ExpiredSignatureError, InvalidTokenError

from app.config.settings import get_settings
from app.core.exceptions import AuthenticationError


class TokenType(StrEnum):
    ACCESS = "access"
    REFRESH = "refresh"
    # NOTE: WebSocket auth does NOT use a JWT type here. ADR-0016 requires
    # an opaque, single-use, server-side-tracked ticket -- a JWT can't be
    # atomically "consumed" (it stays valid until expiry no matter how many
    # times it's used), which violates ADR-0016's single-use requirement.
    # See app/websocket/ticket_store.py instead.


def _create_token(
    *, subject: str, token_type: TokenType, expires_delta: timedelta, extra_claims: dict[str, Any] | None = None
) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)

    payload: dict[str, Any] = {
        "sub": subject,
        "type": token_type.value,
        "iat": now,
        "exp": now + expires_delta,
    }
    if extra_claims:
        payload.update(extra_claims)

    return jwt.encode(payload, settings.JWT_SECRET_KEY.get_secret_value(), algorithm=settings.JWT_ALGORITHM)


def create_access_token(subject: str, extra_claims: dict[str, Any] | None = None) -> str:
    settings = get_settings()
    return _create_token(
        subject=subject,
        token_type=TokenType.ACCESS,
        expires_delta=timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES),
        extra_claims=extra_claims,
    )


def create_refresh_token(subject: str, extra_claims: dict[str, Any] | None = None) -> str:
    settings = get_settings()
    return _create_token(
        subject=subject,
        token_type=TokenType.REFRESH,
        expires_delta=timedelta(days=settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS),
        extra_claims=extra_claims,
    )


def decode_token(token: str, *, expected_type: TokenType | None = None) -> dict[str, Any]:
    """
    Decode and validate a JWT.

    Raises AuthenticationError (never a raw jwt exception) so callers
    in the API layer can rely on a single exception type -> the global
    exception handler already knows how to turn that into a 401.
    """
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY.get_secret_value(), algorithms=[settings.JWT_ALGORITHM])
    except ExpiredSignatureError as exc:
        raise AuthenticationError("Token has expired.") from exc
    except InvalidTokenError as exc:
        raise AuthenticationError("Token is invalid.") from exc

    if expected_type is not None and payload.get("type") != expected_type.value:
        raise AuthenticationError(f"Expected a {expected_type.value} token.")

    return payload
