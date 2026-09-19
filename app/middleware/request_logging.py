"""
Request logging middleware.

Logs every inbound request/outbound response with a correlation ID,
method, path, status code, and duration. No business logic — this
middleware knows nothing about scans, targets, or auth semantics.

Implemented as pure ASGI middleware rather than
starlette.middleware.base.BaseHTTPMiddleware. BaseHTTPMiddleware runs
the downstream app in a separate task spawned via an anyio TaskGroup,
which is a well-documented source of "Future attached to a different
loop" / cross-task cancellation errors once a request touches
anything loop-affinity-sensitive (asyncpg connections in particular).
That surfaced here as an intermittent failure across the integration
suite. Pure ASGI middleware runs everything in the caller's own task,
which avoids the issue entirely -- this isn't just a test workaround,
BaseHTTPMiddleware has the same failure mode in production.
"""

import time
import uuid

from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.logging import get_logger
from app.core.metrics import record_request

logger = get_logger("app.request")

REQUEST_ID_HEADER = "X-Request-ID"


class RequestLoggingMiddleware:
    """Attaches a request ID to every request and logs its lifecycle."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope)
        request_id = request.headers.get(REQUEST_ID_HEADER) or str(uuid.uuid4())
        request.state.request_id = request_id

        start = time.perf_counter()
        status_code: int | None = None

        logger.info(
            "request_started",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "client": request.client.host if request.client else None,
            },
        )

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                headers = MutableHeaders(scope=message)
                headers.append(REQUEST_ID_HEADER, request_id)
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            duration = time.perf_counter() - start
            duration_ms = round(duration * 1000, 2)
            logger.exception(
                "request_failed",
                extra={
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "duration_ms": duration_ms,
                },
            )
            # An exception here means it escaped every route handler and
            # exception handler -- effectively a 500. Recorded as such so
            # /metrics reflects it rather than silently dropping it.
            record_request(
                method=request.method,
                path=_route_template(scope, request),
                status_code=500,
                duration_seconds=duration,
            )
            raise

        duration = time.perf_counter() - start
        duration_ms = round(duration * 1000, 2)
        logger.info(
            "request_completed",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": status_code,
                "duration_ms": duration_ms,
            },
        )
        record_request(
            method=request.method,
            path=_route_template(scope, request),
            status_code=status_code or 0,
            duration_seconds=duration,
        )


def _route_template(scope: Scope, request: Request) -> str:
    """
    Prefer the matched route's path TEMPLATE (e.g. "/scans/{scan_id}")
    over the raw URL path, so per-request identifiers (scan UUIDs, etc.)
    don't each mint a new Prometheus label combination -- unbounded
    label cardinality is a well-known way to make a metrics backend fall
    over. Starlette populates scope["route"] once routing has resolved,
    which by this point (after self.app(...) has run) it has for any
    matched route; unmatched requests (404s) fall back to the raw path,
    which is fine since those don't vary per-resource.
    """
    route = scope.get("route")
    if route is not None and hasattr(route, "path"):
        return route.path
    return request.url.path
