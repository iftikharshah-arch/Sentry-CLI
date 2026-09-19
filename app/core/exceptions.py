"""
Application exception hierarchy.

These are generic, architecture-agnostic exception types that any
service/repository layer can raise once it exists. This module defines
no business-specific exceptions (e.g. nothing scan- or CVE-specific) —
those belong to whoever owns that domain logic, per Claude A's
eventual architecture doc.
"""

from typing import Any


class AppException(Exception):
    """Base class for all application-raised exceptions."""

    status_code: int = 500
    error_code: str = "INTERNAL_ERROR"
    message: str = "An unexpected error occurred."

    def __init__(
        self,
        message: str | None = None,
        *,
        error_code: str | None = None,
        details: list[dict[str, Any]] | None = None,
    ) -> None:
        """
        `details` is a LIST of {field, issue}-shaped dicts, per
        API_CONTRACTS.md section 5's exact example shape -- this used
        to default to and accept a bare dict (e.g. {"field": "sort"}),
        which did not match the approved contract. Found during a
        code review, fix completed here (was started and paused mid-way
        for an unrelated synchronization phase -- finishing it now).
        """
        self.message = message or self.message
        self.error_code = error_code or self.error_code
        self.details = details or []
        super().__init__(self.message)


class ValidationAppException(AppException):
    """Raised for domain-level validation failures (distinct from
    FastAPI/Pydantic's own RequestValidationError, which is handled
    separately)."""

    status_code = 422
    error_code = "VALIDATION_ERROR"
    message = "Validation failed."


class AuthenticationError(AppException):
    """Raised when credentials are missing or invalid."""

    status_code = 401
    error_code = "AUTHENTICATION_ERROR"
    message = "Authentication failed."


class AuthorizationError(AppException):
    """Raised when an authenticated principal lacks permission."""

    status_code = 403
    error_code = "AUTHORIZATION_ERROR"
    message = "You do not have permission to perform this action."


class NotFoundError(AppException):
    """Raised when a requested resource does not exist."""

    status_code = 404
    error_code = "NOT_FOUND"
    message = "The requested resource was not found."


class ConflictError(AppException):
    """Raised on state conflicts (e.g. duplicate unique constraint)."""

    status_code = 409
    error_code = "CONFLICT"
    message = "The request conflicts with the current state of the resource."


class DatabaseError(AppException):
    """Raised when a database operation fails unexpectedly."""

    status_code = 500
    error_code = "DATABASE_ERROR"
    message = "A database error occurred."


class RateLimitError(AppException):
    """Raised when a caller exceeds an allowed rate."""

    status_code = 429
    error_code = "RATE_LIMITED"
    message = "Too many requests."
