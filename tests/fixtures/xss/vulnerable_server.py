"""
Deliberately reflected-XSS-vulnerable fixture server -- stdlib only.

## The vulnerability

`GET /search?q=<value>` reflects `q` directly into an HTML response
with zero escaping -- the textbook reflected-XSS pattern, equivalent
to what a real scanner's `xss_scanner.py` targets.

## Known-vulnerable requests (ground truth for accuracy testing)

- `GET /search?q=<script>alert(1)</script>` -> response body contains
  the literal, unescaped string `<script>alert(1)</script>` inside the
  page (specifically inside a `<p>` element) -- a scanner should be
  able to confirm this by checking that its exact injected marker
  string appears byte-for-byte, unescaped, in the response.
- `GET /search?q="><img src=x onerror=alert(1)>` -> same: the raw
  payload, including the `>` that breaks out of nothing (there's no
  attribute context to break out of here, but the payload still
  reflects unescaped) appears verbatim in the body.

## Known-safe requests

- `GET /search?q=hello` -> body contains `hello` in the expected
  location, no anomaly.
- `GET /health` -> `200 ok`, unrelated to the vulnerable parameter.
"""

from __future__ import annotations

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


class VulnerableXSSHandler(BaseHTTPRequestHandler):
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

        # THE VULNERABILITY: raw string formatting, no HTML-escaping.
        # A real fix is `html.escape(q)` before interpolation -- see
        # hardened_server.py in this same directory.
        body = PAGE_TEMPLATE.format(query=q)
        self._respond(200, body, content_type="text/html")

    def _respond(self, status: int, body: str, *, content_type: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


if __name__ == "__main__":
    from tests.fixtures.common import ManagedServer

    with ManagedServer(VulnerableXSSHandler, port=8903) as server:
        server.serve_forever_blocking()
