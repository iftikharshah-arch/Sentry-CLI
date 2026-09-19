"""
Global exception handlers.

Registers handlers on the FastAPI app so every error — expected
(AppException subclasses), validation (Pydantic/FastAPI), or truly
unexpected — returns a consistent JSON envelope and gets logged.

Response shape, matching API_CONTRACTS.md section 5 EXACTLY (this was
previously a "reasonable default, not an approved contract" -- that
was true when this file was first written, before the contract
existed. Found during a later code review that it had drifted from
the contract once one did exist (lowercase codes vs the contract's
uppercase, dict-shaped `details` vs the contract's list-of-{field,issue}
shape) -- fixed here, completing a fix that was started and paused
mid-way for an unrelated synchronization phase):
    {
        "error": {
            "code": "VALIDATION_ERROR",
            "message": "...",
            "details": [{"field": "value", "issue": "..."}],
            "request_id": "..."
        }
    }
"""

from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.exceptions import AppException
from app.core.logging import get_logger

logger = get_logger("app.errors")


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def _envelope(
    *, code: str, message: str, details: list[dict[str, Any]] | None, request_id: str | None
) -> dict[str, Any]:
    return {
        "error": {
            "code": code,
            "message": message,
            "details": details or [],
            "request_id": request_id,
        }
    }


async def app_exception_handler(request: Request, exc: AppException) -> JSONResponse:
    logger.warning(
        "app_exception",
        extra={
            "request_id": _request_id(request),
            "error_code": exc.error_code,
            "status_code": exc.status_code,
            "path": request.url.path,
        },
    )
    return JSONResponse(
        status_code=exc.status_code,
        content=_envelope(
            code=exc.error_code,
            message=exc.message,
            details=exc.details,
            request_id=_request_id(request),
        ),
    )


def _fastapi_errors_to_contract_details(raw_errors: list[dict[str, Any]]) -> list[dict[str, str]]:
    """
    FastAPI/Pydantic's own RequestValidationError.errors() returns
    entries like {"type": "missing", "loc": ("body", "username"),
    "msg": "Field required", "input": {...}}. API_CONTRACTS.md section
    5's shape is a flatter [{"field": "...", "issue": "..."}] --
    "loc" (a tuple path, often including "body"/"query" as the first
    element) is joined into a dotted field path with that leading
    location-type segment dropped, since a frontend switching on
    `field` almost certainly wants "username", not "body.username".
    """
    details: list[dict[str, str]] = []
    for err in raw_errors:
        loc = err.get("loc", ())
        # Drop the first segment if it's a known location marker
        # (body/query/path/header) rather than an actual field name.
        loc_parts = list(loc)
        if loc_parts and loc_parts[0] in ("body", "query", "path", "header"):
            loc_parts = loc_parts[1:]
        field = ".".join(str(p) for p in loc_parts) if loc_parts else "unknown"
        details.append({"field": field, "issue": err.get("msg", "Invalid value.")})
    return details


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    logger.info(
        "request_validation_error",
        extra={"request_id": _request_id(request), "errors": exc.errors(), "path": request.url.path},
    )
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content=_envelope(
            code="VALIDATION_ERROR",
            message="Request validation failed.",
            details=_fastapi_errors_to_contract_details(exc.errors()),
            request_id=_request_id(request),
        ),
    )


async def http_exception_handler(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    logger.info(
        "http_exception",
        extra={
            "request_id": _request_id(request),
            "status_code": exc.status_code,
            "path": request.url.path,
        },
    )
    return JSONResponse(
        status_code=exc.status_code,
        content=_envelope(
            code="HTTP_ERROR",
            message=str(exc.detail),
            details=None,
            request_id=_request_id(request),
        ),
    )


async def database_exception_handler(
    request: Request, exc: SQLAlchemyError
) -> JSONResponse:
    logger.exception(
        "database_exception",
        extra={"request_id": _request_id(request), "path": request.url.path},
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=_envelope(
            code="DATABASE_ERROR",
            message="A database error occurred.",
            details=None,
            request_id=_request_id(request),
        ),
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception(
        "unhandled_exception",
        extra={"request_id": _request_id(request), "path": request.url.path},
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=_envelope(
            code="INTERNAL_ERROR",
            message="An unexpected error occurred.",
            details=None,
            request_id=_request_id(request),
        ),
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Wire all handlers onto the FastAPI app. Call once in main.py."""
    app.add_exception_handler(AppException, app_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(SQLAlchemyError, database_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
