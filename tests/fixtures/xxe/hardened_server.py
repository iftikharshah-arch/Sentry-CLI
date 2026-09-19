"""
Hardened counterpart of vulnerable_server.py in this same directory.

## The fix

Reject any request body containing a `<!DOCTYPE` declaration outright
(400 Bad Request) before any parsing happens at all -- the standard,
recommended XXE mitigation for any parser, not specific to this
fixture. (For completeness: this fixture also simply never implements
the hand-rolled entity-substitution step the vulnerable version added
-- and per that file's own caveat, plain `xml.etree.ElementTree` on
its own is already safe against classic external-entity XXE by
default, so this endpoint would be safe even without the explicit
DOCTYPE rejection below. The rejection is included anyway because it's
the defense-in-depth pattern a real hardened endpoint should have, and
because it gives a clean, explicit 400 for the "DOCTYPE present at
all" case rather than relying implicitly on "the parser happens not to
expand it.")

## Known-safe requests (every one of these should be safe here)

- The exact "known-vulnerable request" from vulnerable_server.py's
  docstring -> `400 Bad Request`, "DOCTYPE not allowed", body of
  `/tmp/xxe_fixture_secret.txt` never appears anywhere in the
  response -- the clearest side-by-side comparison against the
  vulnerable version.
- `POST /parse` with `<root><data>hello</data></root>` (no DOCTYPE) ->
  `200`, body contains `hello`, same as the vulnerable version's
  known-safe case.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse


class HardenedXXEHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        pass

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._respond(200, "ok\n", content_type="text/plain")
        else:
            self._respond(404, "not found\n", content_type="text/plain")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/parse":
            self._respond(404, "not found\n", content_type="text/plain")
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")

        # THE FIX: reject DOCTYPE outright, before any parsing.
        if "<!DOCTYPE" in raw_body:
            self._respond(400, "DOCTYPE not allowed\n", content_type="text/plain")
            return

        try:
            root = ET.fromstring(raw_body)
        except ET.ParseError as exc:
            self._respond(400, f"XML parse error: {exc}\n", content_type="text/plain")
            return

        texts = [elem.text for elem in root.iter() if elem.text and elem.text.strip()]
        body = "\n".join(texts) + "\n"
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

    with ManagedServer(HardenedXXEHandler, port=8906) as server:
        server.serve_forever_blocking()
