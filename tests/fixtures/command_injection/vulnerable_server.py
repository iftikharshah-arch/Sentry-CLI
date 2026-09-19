"""
Deliberately command-injection-vulnerable fixture server -- stdlib
only.

## !! REAL RISK -- READ THIS BEFORE RUNNING THIS FILE !!

Unlike the SQLi/XSS/XXE fixtures in this directory, this one is a
**genuine, unrestricted shell command injection** -- `shell=True` with
naive string interpolation means ANY shell metacharacter an attacker
sends (`;`, `|`, `&&`, `$(...)`, backticks, `>` redirection) is
interpreted by a real `/bin/sh`, not simulated. This is the same
tradeoff DVWA's own "Command Injection" page makes, and it's treated
the same way here: **only run this on a disposable/isolated machine,
container, or VM you would not mind being altered.** Do not run this
on a host with anything you can't afford to lose, and do not bind it
to anything other than `127.0.0.1` (this file doesn't, and you
shouldn't change that).

When testing this fixture yourself, only send benign, verifiable-but-
harmless payloads (e.g. `; echo INJECTED_MARKER`) -- this file does
not and cannot enforce that for you; the vulnerability being
demonstrated is precisely that it will run whatever you send it.

## The vulnerability

`GET /ping?host=<value>` runs `echo pinging <value>` via
`subprocess.run(..., shell=True)` with `host` interpolated directly
into the command string -- no `shlex.quote()`, no allowlist, no
`shell=False` + argument list (which would have been the fix -- see
hardened_server.py in this same directory).

## Known-vulnerable request (ground truth for accuracy testing)

`GET /ping?host=localhost; echo INJECTED_MARKER_xyz789` -> response
body contains the string `INJECTED_MARKER_xyz789` on its own line,
produced by a SECOND command (`echo INJECTED_MARKER_xyz789`) that only
ran because the `;` shell metacharacter was interpreted, not because
the application intended to run it. This is the standard, safe-to-run
proof pattern for command injection: prove a second, attacker-chosen
command executed, without that command doing anything destructive.

## Known-safe request

`GET /ping?host=localhost` -> response body is exactly
`pinging localhost\n`, no anomaly.
"""

from __future__ import annotations

import subprocess
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse


class VulnerableCommandInjectionHandler(BaseHTTPRequestHandler):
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

        # THE VULNERABILITY: shell=True + naive string interpolation.
        # A real fix is `shell=False` with an argument LIST -- see
        # hardened_server.py in this same directory.
        command = f"echo pinging {host}"
        result = subprocess.run(
            command, shell=True, capture_output=True, text=True, timeout=5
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

    print(
        "\n!! This server has a REAL, unrestricted shell command "
        "injection vulnerability. Only run it in a disposable/isolated "
        "environment. See this file's module docstring. !!\n"
    )
    with ManagedServer(VulnerableCommandInjectionHandler, port=8907) as server:
        server.serve_forever_blocking()
