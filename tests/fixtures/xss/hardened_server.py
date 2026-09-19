"""
Hardened counterpart of vulnerable_server.py in this same directory --
identical page structure and endpoints, but `q` is HTML-escaped before
interpolation, plus a `Content-Security-Policy` header as defense in
depth.

## The fix

`html.escape(q)` (stdlib, `<`/`>`/`&`/`"`/`'` all get entity-encoded)
before the value is placed into the response body -- so an injected
`<script>` tag reaches the browser as inert text
(`&lt;script&gt;alert(1)&lt;/script&gt;`), never as a parsed element.
`Content-Security-Policy: default-src 'self'` is added as a second,
independent layer -- even if some other, unescaped injection point
were found elsewhere on a real page, an inline `<script>` would still
be blocked by the policy.

## Known-safe requests (every one of these should be safe here)

- `GET /search?q=<script>alert(1)</script>` -> response body contains
  the *escaped* string `&lt;script&gt;alert(1)&lt;/script&gt;`, not
  the raw tag -- the single clearest side-by-side comparison against
  the vulnerable version's byte-for-byte-unescaped reflection.
- `GET /search?q="><img src=x onerror=alert(1)>` -> same, fully
  escaped.
"""

from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

PAGE_TEMPLATE = """<!DOCTYPE html>
<html>
<head><title>Search</title></head>
<body>
<p>You searched for: {query}</p>
</body>
</html>
"""


class HardenedXSSHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        pass

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)

        if parsed.path == "/health":
            self._respond(200, "ok\n", content_type="text/plain")
            return

        if parsed.path != "/search":
            self._respond(404, "not found\n", content_type="text/plain")
            return

        query_params = parse_qs(parsed.query, keep_blank_values=True)
        q = query_params.get("q", [""])[0]

        # THE FIX: escape before interpolating.
        safe_q = html.escape(q)
        body = PAGE_TEMPLATE.format(query=safe_q)
        self._respond(200, body, content_type="text/html")

    def _respond(self, status: int, body: str, *, content_type: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        # Defense in depth, independent of the escaping fix above.
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.end_headers()
        self.wfile.write(encoded)


if __name__ == "__main__":
    from tests.fixtures.common import ManagedServer

    with ManagedServer(HardenedXSSHandler, port=8904) as server:
        server.serve_forever_blocking()
