"""
Shared HTTP helper for scanner modules.

ThreatModel.md Boundary 3: "the target is not trusted ... Scanners
must treat all target responses as hostile input." This centralizes
the defensive behavior (timeouts, response-size caps) so individual
scanners don't each reinvent it -- and so a mistake in one scanner
doesn't mean a missing cap.

Also centralizes consumption of `ScanContext.auth_headers` /
`auth_cookies` / `rate_limiter` (--auth-config / --rate-limit), per
HANDOFF_claude7_auth_rate_limit.md. Before this, both flags were
resolved into ScanContext but never applied by any scanner's own
request code -- they silently did nothing. Fixed here rather than in
each of the 17 HTTP-based scanner modules individually:

- `make_client(context)` applies `context.auth_headers` /
  `context.auth_cookies` as the httpx client's *default*
  headers/cookies. httpx merges client defaults with any per-request
  `headers=`/`cookies=` automatically; per-request wins on collision.
- `throttle(context)` awaits `context.rate_limiter.acquire()` when
  set; `safe_get(..., context=...)` calls it internally before every
  GET, and any scanner with its own POST/etc. helper should call it
  explicitly (see xxe_scanner.py's `_safe_post`, http_method_scanner.py's
  raw OPTIONS request).
- `determine_base_url(..., context=...)` forwards `context` to
  `safe_get` so even the scheme-detection probe is rate-limited.

This centralization was written and structurally verified (source
read, py_compile, a mirrored-logic smoke test -- see
tests/unit/test_http_client_context.py) but not executed against real
httpx in this sandbox (Tier 2 -- no network access to install it). A
Tier 1 pass importing httpx for real and confirming the header/cookie
merge behavior against this project's pinned httpx==0.27.2 is still
needed before this is trusted in production.
"""

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlsplit

import httpx
import httpcore
from httpcore._backends.auto import AutoBackend

from app.config.settings import get_settings
from app.core.redaction import redact
from app.engine.security.target_validation import revalidate_before_connect

if TYPE_CHECKING:
    # Avoids a runtime dependency from this module on app.engine.scanners.base
    # (which itself avoids a runtime dependency on app.cli -- see that
    # file's own TYPE_CHECKING guard around RateLimiter). String-quoted
    # forward references below mean no runtime import is needed either.
    from app.engine.scanners.base import ScanContext


@dataclass
class CappedResponse:
    status_code: int
    headers: dict[str, str]
    text: str  # truncated to SCANNER_HTTP_MAX_RESPONSE_BYTES
    truncated: bool
    elapsed_seconds: float
    # Deliberately contains names/attribute tokens only, never cookie values.
    cookie_metadata: list[dict[str, object]] | None = None


def _cookie_metadata(headers: httpx.Headers) -> list[dict[str, object]]:
    """Return only the non-secret parts scanners legitimately need from Set-Cookie."""
    metadata: list[dict[str, object]] = []
    for raw_cookie in headers.get_list("set-cookie"):
        parts = [part.strip() for part in raw_cookie.split(";") if part.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip().lower()
        attributes_set: set[str] = set()
        for part in parts[1:]:
            key, separator, value = part.partition("=")
            key = key.strip().lower()
            if key:
                attributes_set.add(key)
                if separator and value.strip():
                    attributes_set.add(f"{key}={value.strip().lower()}")
        attributes = sorted(attributes_set)
        if name:
            metadata.append({"name": name, "attributes": attributes})
    return metadata


class _ValidatedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Resolve, validate, and pin the exact IP used for each TCP connection."""

    def __init__(self) -> None:
        self._backend = AutoBackend()

    async def connect_tcp(
        self, host, port, timeout=None, local_address=None, socket_options=None
    ):
        validated = await revalidate_before_connect(host.decode() if isinstance(host, bytes) else host)
        return await self._backend.connect_tcp(
            host=validated.resolved_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise OSError("Unix-domain sockets are not valid scanner HTTP destinations.")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


def _validated_transport(settings) -> httpx.AsyncHTTPTransport:
    transport = httpx.AsyncHTTPTransport(
        verify=True,
        trust_env=False,
        limits=httpx.Limits(max_connections=10),
    )
    # httpx 0.27 delegates connections to httpcore's pool. Supplying the
    # validating backend here preserves the original hostname for Host/SNI
    # while the socket itself connects only to the checked IP.
    transport._pool._network_backend = _ValidatedNetworkBackend()
    return transport


async def throttle(context: "ScanContext | None") -> None:
    """
    Awaits `context.rate_limiter.acquire()` when a rate limiter is
    configured (--rate-limit); a no-op when `context` is None or has
    no rate limiter set. Centralized so every request path (safe_get,
    and any scanner's own non-GET helper) gets throttling for free by
    passing `context` through, instead of each module hand-rolling its
    own `if context and context.rate_limiter: await ...` check.
    """
    if context is not None and context.rate_limiter is not None:
        await context.rate_limiter.acquire()


async def validate_http_url(url: str) -> None:
    """Validate an HTTP(S) request destination immediately before I/O."""
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Scanner request URL must be absolute HTTP(S).")
    await revalidate_before_connect(parsed.hostname)


async def safe_get(
    client: httpx.AsyncClient,
    url: str,
    *,
    follow_redirects: bool = True,
    headers: dict[str, str] | None = None,
    context: "ScanContext | None" = None,
) -> CappedResponse | None:
    """
    GET with a hard timeout and a hard cap on how much body we read,
    to defend against decompression bombs / intentionally huge or slow
    responses (ThreatModel.md, Denial of Service). Returns None on any
    network-level failure rather than raising -- scanners treat a
    failed probe as "no data," not a crash.

    `headers` is optional and additive -- every existing call site
    (which doesn't pass it) is unaffected. Added specifically so
    security_header_scanner's CORS probe (which needs a custom
    `Origin` header) doesn't have to bypass this shared cap/timeout
    protection with its own raw `client.get()` call, which is exactly
    what it was doing before this parameter existed.

    `context` is optional. When passed:
    - awaits `throttle(context)` before sending, so --rate-limit
      applies to this request.
    - auth headers/cookies are NOT applied per-call here; they're
      already set as the client's default headers/cookies by
      `make_client(context)`, so every request made through that
      client carries them without each call site repeating them. This
      parameter exists so callers have one place to opt into
      throttling, not a second place to configure auth.
    """
    settings = get_settings()
    current_url = url
    original_origin = None
    max_redirects = 5 if follow_redirects else 0

    for redirect_count in range(max_redirects + 1):
        parsed = urlsplit(current_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        await revalidate_before_connect(parsed.hostname)
        origin = (parsed.scheme.lower(), parsed.hostname.lower(), parsed.port)
        if original_origin is None:
            original_origin = origin
        elif origin != original_origin:
            # Cross-origin redirects are neither required for scanner accuracy
            # nor safe when the client carries authentication defaults.
            return None

        await throttle(context)
        start = time.perf_counter()
        try:
            async with client.stream(
                "GET", current_url, follow_redirects=False,
                timeout=settings.SCANNER_HTTP_TIMEOUT_SECONDS, headers=headers,
            ) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    location = response.headers.get("location")
                    if not follow_redirects or not location or redirect_count >= max_redirects:
                        return CappedResponse(
                            status_code=response.status_code,
                            headers=redact(dict(response.headers)), text="", truncated=False,
                            elapsed_seconds=time.perf_counter() - start,
                            cookie_metadata=_cookie_metadata(response.headers),
                        )
                    current_url = urljoin(current_url, location)
                    continue

                chunks: list[bytes] = []
                total = 0
                truncated = False
                async for chunk in response.aiter_bytes():
                    remaining = settings.SCANNER_HTTP_MAX_RESPONSE_BYTES - total
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        truncated = True
                        break
                    chunks.append(chunk)
                    total += len(chunk)

                body = b"".join(chunks)
                text = body.decode(response.encoding or "utf-8", errors="replace")

            # NOTE: response.elapsed is httpx's own timer, but it's only
            # populated once the streamed response is closed -- reading
            # it here, still inside the `async with` block, raises
            # RuntimeError every time (this broke every HTTP-based
            # scanner that goes through determine_base_url). Timing it
            # ourselves sidesteps httpx's closed-state requirement and
            # is simpler than restructuring the context manager.
                return CappedResponse(
                    status_code=response.status_code, headers=redact(dict(response.headers)),
                    text=text, truncated=truncated,
                    elapsed_seconds=time.perf_counter() - start,
                    cookie_metadata=_cookie_metadata(response.headers),
                )
        except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPError):
            return None
    return None


async def determine_base_url(client: httpx.AsyncClient, host: str, *, context: "ScanContext | None" = None) -> str:
    """
    Tries https:// first, falls back to http://. Each HTTP-based
    scanner calls this independently rather than sharing state through
    another module's output -- keeps modules isolated per
    SCAN_MANAGER.md section 9 ("a module must not import or call
    another module"), at the cost of one extra probe per module. That
    trade-off favors correctness/isolation over a small efficiency
    gain, appropriate for Phase 1.

    `context` forwards to `safe_get` so --rate-limit applies even to
    this scheme-detection probe, not just the scanner's "real" requests
    that come after it.
    """
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        response = await safe_get(client, url, follow_redirects=True, context=context)
        if response is not None:
            return f"{scheme}://{host}"
    # Both failed -- default to http so downstream modules still have
    # something to attempt against (their own probes will also fail
    # gracefully and report that).
    return f"http://{host}"


def make_client(context: "ScanContext | None" = None) -> httpx.AsyncClient:
    """
    `context` is optional -- every pre-existing call site (`make_client()`
    with no argument) behaves exactly as before: no default
    headers/cookies applied. When passed, `context.auth_headers` /
    `context.auth_cookies` (populated by --auth-config, see
    app/cli/auth.py) become this client's default headers/cookies, so
    every request a scanner makes through it is authenticated without
    that scanner needing its own auth-handling code. Per-request
    `headers=`/`cookies=` (e.g. safe_get's own `headers` param, or a
    scanner's deliberately-unauthenticated probe) still take priority
    over these defaults on key collision -- standard httpx client
    behavior, not something this function re-implements.

    Deliberately NOT used by idor_scanner.py: that module's whole
    methodology depends on every probe being sent anonymously (proving
    an object is reachable *without* authorization). Applying
    --auth-config there would silently change what the module proves
    without changing its "unauthenticated" self-description in its own
    findings text. idor_scanner.py calls `make_client()` with no
    context for that reason, while still threading `context` through
    to `safe_get` so --rate-limit still applies (throttling doesn't
    touch headers/cookies, so there's no methodology conflict there).
    See that module's docstring for the full reasoning.
    """
    settings = get_settings()
    kwargs: dict = {
        "timeout": settings.SCANNER_HTTP_TIMEOUT_SECONDS,
        "transport": _validated_transport(settings),
        "trust_env": False,
        # Never verify=False -- TLS errors are scan-relevant data (the
        # tls_scanner surfaces them), not something to silently ignore.
    }
    if context is not None:
        if context.auth_headers:
            kwargs["headers"] = dict(context.auth_headers)
        if context.auth_cookies:
            kwargs["cookies"] = dict(context.auth_cookies)
    return httpx.AsyncClient(**kwargs)
