#!/usr/bin/env python3
"""
session_fixture.py -- small local HTTP fixture exercising the
scenarios session_security_scanner.py (Round 4, Prompt 7) is written
to distinguish: session fixation and predictable session tokens.

  --mode weak
      Session cookie values are short, sequential integers
      (e.g. "1000", "1001", "1002", ...) issued from a shared counter
      -- the "literally incrementing integers" case, expected HIGH for
      the predictable-token check. On POST /login (any credentials,
      never actually checked), the SAME session cookie value is kept
      -- no regeneration -- reproducing the fixation-susceptible
      pattern, expected MEDIUM.

  --mode strong
      Session cookie values are secrets.token_urlsafe(32) (43
      characters, cryptographically random) -- expected no finding for
      the predictable-token check. On POST /login, a brand-new random
      session value is issued and the old one is invalidated --
      expected no finding for the fixation check.

Stdlib only (http.server + secrets + itertools). A fresh session
cookie is issued on any request that doesn't already carry one, so
repeated GETs from a client with no cookie jar (or from a scanner
issuing 3-5 separate fresh requests, per the prompt's predictable-
token check) will each observe a new, independent value -- exactly
the sampling setup session_security_scanner.py needs.

Usage:
    python3 session_fixture.py --mode weak   --port 8005
    python3 session_fixture.py --mode strong --port 8006

Endpoints:
    GET  /       -- homepage; issues a session cookie if none present.
    GET  /login  -- login form (method=post action=/login), for
                    csrf_scanner-style form discovery to find.
    POST /login  -- accepts any username/password (never validated --
                    this fixture is only about session-token handling,
                    not authentication logic) and applies the mode's
                    fixation behavior.
"""

from __future__ import annotations

import argparse
import itertools
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie

_WEAK_COUNTER = itertools.count(1000)

_LOGIN_FORM_HTML = """<!doctype html>
<html><body>
<h1>Fixture login</h1>
<form method="post" action="/login">
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="submit" value="Log in">
</form>
</body></html>
"""

_HOME_HTML = "<!doctype html><html><body><h1>Fixture home</h1></body></html>"


def _new_session_value(mode: str) -> str:
    if mode == "weak":
        return str(next(_WEAK_COUNTER))
    return secrets.token_urlsafe(32)


def _read_session_cookie(headers) -> str | None:
    raw = headers.get("Cookie")
    if not raw:
        return None
    jar = SimpleCookie()
    jar.load(raw)
    morsel = jar.get("sessionid")
    return morsel.value if morsel else None


def make_handler(mode: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "SessionFixture/1.0"

        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path == "/":
                self._respond_html(200, _HOME_HTML, ensure_session=True)
                return
            if self.path == "/login":
                self._respond_html(200, _LOGIN_FORM_HTML, ensure_session=True)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            if self.path != "/login":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)  # body content (credentials) is never inspected

            existing = _read_session_cookie(self.headers)

            if mode == "weak":
                # Fixation-susceptible: keep whatever session value the
                # client already had (issuing one first if it somehow
                # had none), unchanged, across the "authentication" event.
                session_value = existing or _new_session_value(mode)
                body = f"Login accepted (not really validated). session unchanged: {session_value}".encode()
            else:
                # Fixation-resistant: always issue a brand-new session
                # value on login, regardless of what the client
                # presented before.
                session_value = _new_session_value(mode)
                body = f"Login accepted (not really validated). session regenerated: {session_value}".encode()

            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", f"sessionid={session_value}; Path=/; HttpOnly")
            self.end_headers()
            self.wfile.write(body)

        def _respond_html(self, status: int, html: str, ensure_session: bool) -> None:
            body = html.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if ensure_session and _read_session_cookie(self.headers) is None:
                session_value = _new_session_value(mode)
                self.send_header("Set-Cookie", f"sessionid={session_value}; Path=/; HttpOnly")
            self.end_headers()
            self.wfile.write(body)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mode", choices=["weak", "strong"], default="weak")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8005)
    args = parser.parse_args()

    handler = make_handler(args.mode)
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"session_fixture: mode={args.mode} listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
