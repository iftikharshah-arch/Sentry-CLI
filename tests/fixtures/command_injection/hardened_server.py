"""
Hardened counterpart of vulnerable_server.py in this same directory --
same endpoint, but `shell=False` with an argument list instead of a
shell string.

## The fix

`subprocess.run(["echo", "pinging", host], shell=False, ...)` -- `host`
is passed as a single, separate argv element. There is no shell
involved at all, so shell metacharacters in `host` (`;`, `|`, `$()`,
backticks) are never interpreted as command separators or
substitutions -- they're just literal characters inside one argument
to `echo`, which will print them back verbatim, not execute them.

## Known-safe requests (every one of these should be safe here)

- The exact "known-vulnerable request" from vulnerable_server.py's
  docstring (`?host=localhost; echo INJECTED_MARKER_xyz789`) -> body
  is `pinging localhost; echo INJECTED_MARKER_xyz789\n` -- the entire
  string printed literally by `echo` as ONE argument, no second
  command ran, `INJECTED_MARKER_xyz789` appears only because `echo`
  printed the literal text it was given, not because a second command
  executed. (A scanner should distinguish this from the vulnerable
  version's case by confirming the marker appears in a context
  consistent with "echoed input," e.g. alongside the rest of the
  literal payload text, vs. appearing alone on its own line.)
- `GET /ping?host=localhost` -> `pinging localhost\n`, identical to
  the vulnerable version's safe case.

This is intentionally the SAFE way to leave a real subprocess-backed
endpoint running (no `shell=True`, no risk of arbitrary command
execution) -- unlike its vulnerable counterpart, this file's own
docstring carries no special running-environment warning.
"""

from __future__ import annotations

import subprocess
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse


class HardenedCommandInjectionHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        pass

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)

        if parsed.path == "/health":
            self._respond(200, "ok\n", content_type="text/plain")
            return

        if parsed.path != "/ping":
            self._respond(404, "not found\n", content_type="text/plain")
            return

        query_params = parse_qs(parsed.query)
        host = query_params.get("host", [""])[0]

        # THE FIX: shell=False, argument list -- no shell involved at
        # all, so shell metacharacters in `host` are inert.
        result = subprocess.run(
            ["echo", "pinging", host], shell=False, capture_output=True, text=True, timeout=5
        )
        body = result.stdout + result.stderr
        self._respond(200, body, content_type="text/plain")

    def _respond(self, status: int, body: str, *, content_type: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


if __name__ == "__main__":
    from tests.fixtures.common import ManagedServer

    with ManagedServer(HardenedCommandInjectionHandler, port=8908) as server:
        server.serve_forever_blocking()
