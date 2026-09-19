"""
Security headers middleware.

Implemented directly rather than waiting on BUG-018's snippet (never
received) -- these are industry-standard, well-understood headers with
no proprietary business logic involved, unlike the Risk Engine.

Implemented as pure ASGI middleware, matching request_logging.py's
established pattern in this codebase (not starlette.middleware.base.
BaseHTTPMiddleware, which has a documented history of cross-task/
cross-event-loop issues under real concurrent load -- see
request_logging.py's own docstring for the full story).

Every header below is documented at its point of definition with what
it does and why this specific value was chosen. Applied to every
response from this API.
"""

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# HSTS: tells the browser to only ever connect to this host over
# HTTPS for the next `max-age` seconds, even if the user types
# "http://" or clicks an "http://" link -- protects against SSL-
# stripping downgrade attacks. `includeSubDomains` extends that
# protection to every subdomain, not just the exact host. 1 year
# (31536000s) matches the commonly recommended minimum for real
# protection (shorter windows re-expose users to downgrade attacks
# every time the header isn't freshly re-sent). Deliberately NOT
# including `preload`: that requires actually submitting the domain
# to the browser vendors' hardcoded preload list, which is a much
# harder-to-reverse commitment than this middleware should make on a
# deployment's behalf without an explicit, informed decision to do so.
# Harmless to send over a plain HTTP connection (browsers simply
# ignore it in that case) -- so this is sent unconditionally rather
# than trying to detect TLS at the app layer, which is unreliable
# anyway when TLS is terminated at a reverse proxy in front of the app
# (the deployment's actual topology, per DEPLOYMENT_GUIDE.md).
_HSTS = "max-age=31536000; includeSubDomains"

# Stops the browser from "MIME-sniffing" a response's content type
# away from what the Content-Type header actually declares. Without
# this, a browser might decide to execute a response as JavaScript or
# HTML based on sniffed content even when the server explicitly
# labeled it as e.g. application/json -- a real vector for stored-XSS-
# via-upload style attacks. There is no legitimate reason for a JSON
# API to ever want sniffing enabled, so this is unconditional.
_CONTENT_TYPE_OPTIONS = "nosniff"

# Prevents this API's responses from being rendered inside a <frame>/
# <iframe>/<object> on ANY site, including this API's own frontend --
# DENY (not SAMEORIGIN) because this is a pure JSON API with no HTML
# page of its own that would ever legitimately need to be framed.
# Blocks clickjacking-style attacks that rely on framing a page to
# trick a user into interacting with it invisibly. Superseded in
# modern browsers by CSP's frame-ancestors (below), but still included
# for older browsers that don't support that CSP directive.
_FRAME_OPTIONS = "DENY"

# Controls how much of THIS site's URL gets sent as the Referer header
# when a request originates from here and follows a link elsewhere.
# strict-origin-when-cross-origin sends the full URL for same-origin
# requests (useful for this API's own request correlation/analytics
# use, if any), but only the origin (scheme+host, no path/query) for
# cross-origin requests, and nothing at all when downgrading from
# HTTPS to HTTP. This is the modern, balanced default recommended by
# MDN/OWASP -- avoids leaking potentially sensitive path/query data
# (e.g. a scan ID or token fragment) to third-party sites a response
# might reference, without breaking legitimate same-origin referrer
# use entirely.
_REFERRER_POLICY = "strict-origin-when-cross-origin"

# Explicitly disables browser features this API has no legitimate use
# for. A browser feature left unspecified here is left at the
# browser's own default (usually allowed for same-origin), so every
# sensitive feature this API doesn't need is listed here, each set to
# an empty allowlist (disabled for every origin, including this one).
# This API never asks a browser to access a camera, microphone,
# location, or handle a payment request -- if a future frontend
# legitimately needs one of these, it should be re-enabled deliberately
# here, not left open by default in the meantime.
_PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"

# CSP is the strongest of these headers and the one most likely to
# break something if applied carelessly, hence the extra care here:
#
# Default (everything under /api/... and anywhere else not matched
# below): default-src 'none' -- this is a pure JSON API. Its responses
# are never HTML that a browser would execute script/styles/frames
# from, so there is no legitimate content type this API serves that
# needs ANY source allowed. frame-ancestors 'none' backs up
# X-Frame-Options: DENY at the CSP level (the modern mechanism,
# supported by more browsers going forward). base-uri 'none' and
# form-action 'none' close off two narrower injection vectors that
# default-src alone doesn't cover.
_CSP_DEFAULT = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

# The built-in interactive API docs (/docs = Swagger UI, /redoc =
# ReDoc) are real, working, genuinely useful HTML pages that load
# their JS/CSS from a CDN (FastAPI's own default -- see
# fastapi.openapi.docs.get_swagger_ui_html's defaults). The strict
# default above would break them outright. This is deliberately
# narrower than default-src 'none': allows exactly the CDN and inline
# styles/scripts Swagger UI and ReDoc actually need to render, and
# nothing else.
_CSP_DOCS = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://fastapi.tiangolo.com https://cdn.jsdelivr.net; "
    "font-src 'self' data: https://cdn.jsdelivr.net; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)

_DOCS_PATHS = frozenset({"/docs", "/redoc", "/docs/oauth2-redirect"})


class SecurityHeadersMiddleware:
    """Adds the standard secure-response-header set to every response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        csp = _CSP_DOCS if path in _DOCS_PATHS else _CSP_DEFAULT

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Strict-Transport-Security"] = _HSTS
                headers["X-Content-Type-Options"] = _CONTENT_TYPE_OPTIONS
                headers["X-Frame-Options"] = _FRAME_OPTIONS
                headers["Referrer-Policy"] = _REFERRER_POLICY
                headers["Permissions-Policy"] = _PERMISSIONS_POLICY
                headers["Content-Security-Policy"] = csp
            await send(message)

        await self.app(scope, receive, send_wrapper)
