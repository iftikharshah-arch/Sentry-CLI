#!/usr/bin/env python3
"""
upload_fixture.py -- small local HTTP fixture exercising the three
outcomes file_upload_scanner.py (Round 4, Prompt 6) is written to
distinguish:

  1. VULNERABLE : a dangerous extension (.php, .asp, .jsp, ...) is
     accepted UNCHANGED and the response discloses a URL to the
     uploaded file. Expected finding: HIGH.
  2. VULNERABLE + no URL disclosed : same acceptance, but the response
     body carries no path/URL for the uploaded file. Expected finding:
     MEDIUM. Reachable by combining --mode vulnerable with
     --disclose-url no.
  3. HARDENED : a dangerous extension is rejected (400) OR silently
     sanitized (renamed to a safe extension before being accepted).
     Expected finding: none -- and file_upload_scanner.py's prompt
     explicitly wants the sanitization observed and reported as
     negative evidence, which is why the response body says exactly
     what was done.

Stdlib only (http.server + a minimal multipart/form-data parser) so
this fixture has no install step. Not a general-purpose upload
handler -- just enough surface for a scanner to probe.

Usage:
    python3 upload_fixture.py --mode vulnerable --port 8001
    python3 upload_fixture.py --mode vulnerable --disclose-url no --port 8001
    python3 upload_fixture.py --mode hardened --port 8002

Endpoints:
    GET  /            -- HTML page with a single <input type="file">
                          form (method=post, enctype=multipart/form-data,
                          action=/upload) for form-discovery logic to find.
    POST /upload       -- accepts the multipart upload, applies the
                          selected mode's logic, returns a plain-text
                          body describing what happened.
    GET  /uploads/<n>  -- serves back whatever was "saved" under mode
                          VULNERABLE, for completeness only. The
                          scanner is explicitly instructed NOT to visit
                          this (see Prompt 6, item 2b) -- it exists so
                          a human validating the fixture by hand can
                          confirm the file really was stored as-is.
"""

from __future__ import annotations

import argparse
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DANGEROUS_EXTENSIONS = (".php", ".php3", ".php4", ".php5", ".phtml", ".asp", ".aspx", ".jsp", ".jspx", ".cgi", ".sh")
SAFE_SUBSTITUTE_EXTENSION = ".txt"

_STORE: dict[str, bytes] = {}  # filename -> raw content, VULNERABLE mode only

_UPLOAD_FORM_HTML = """<!doctype html>
<html><body>
<h1>Fixture upload endpoint</h1>
<form method="post" action="/upload" enctype="multipart/form-data">
  <input type="file" name="file">
  <input type="submit" value="Upload">
</form>
</body></html>
"""


def _parse_multipart(body: bytes, content_type: str) -> tuple[str | None, bytes | None]:
    """
    Minimal multipart/form-data parser: enough to pull the first
    file-part's filename and content out of a single-field
    <input type="file" name="file"> submission. Not a general-purpose
    parser -- deliberately small, this is a fixture, not production code.
    """
    match = re.search(r'boundary="?([^";]+)"?', content_type)
    if not match:
        return None, None
    boundary = ("--" + match.group(1)).encode()
    parts = body.split(boundary)
    for part in parts:
        if b"filename=" not in part:
            continue
        header_blob, _, content = part.partition(b"\r\n\r\n")
        if not content:
            continue
        content = content.rstrip(b"\r\n-")  # trailing CRLF + closing boundary dashes
        header_text = header_blob.decode("utf-8", errors="replace")
        name_match = re.search(r'filename="([^"]*)"', header_text)
        if not name_match:
            continue
        return name_match.group(1), content
    return None, None


def _extension_of(filename: str) -> str:
    idx = filename.rfind(".")
    return filename[idx:].lower() if idx != -1 else ""


def make_handler(mode: str, disclose_url: bool, host: str, port: int):
    class Handler(BaseHTTPRequestHandler):
        server_version = "UploadFixture/1.0"

        def log_message(self, fmt, *args):  # quieter test runs
            pass

        def do_GET(self):
            if self.path == "/":
                body = _UPLOAD_FORM_HTML.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/uploads/"):
                filename = self.path[len("/uploads/"):]
                content = _STORE.get(filename)
                if content is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            if self.path != "/upload":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            content_type = self.headers.get("Content-Type", "")
            filename, content = _parse_multipart(body, content_type)

            if filename is None:
                self._respond(400, "No file part found in multipart body.")
                return

            ext = _extension_of(filename)
            is_dangerous = ext in DANGEROUS_EXTENSIONS

            if mode == "hardened" and is_dangerous:
                sanitized_name = filename[: -len(ext)] + SAFE_SUBSTITUTE_EXTENSION if ext else filename + SAFE_SUBSTITUTE_EXTENSION
                _STORE[sanitized_name] = content
                msg = (
                    f"Upload accepted. filename sanitized: {filename!r} -> {sanitized_name!r} "
                    f"(dangerous extension {ext!r} stripped before storage)."
                )
                if disclose_url:
                    msg += f" url=http://{host}:{port}/uploads/{sanitized_name}"
                self._respond(200, msg)
                return

            if mode == "hardened" and not is_dangerous:
                _STORE[filename] = content
                msg = f"Upload accepted. filename={filename!r} (safe extension, no sanitization needed)."
                if disclose_url:
                    msg += f" url=http://{host}:{port}/uploads/{filename}"
                self._respond(200, msg)
                return

            # mode == "vulnerable": no validation at all, any extension
            # is accepted verbatim, regardless of danger.
            _STORE[filename] = content
            msg = f"Upload accepted. filename={filename!r} (no server-side extension/content-type validation)."
            if disclose_url:
                msg += f" url=http://{host}:{port}/uploads/{filename}"
            self._respond(200, msg)

        def _respond(self, status: int, message: str) -> None:
            body = message.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mode", choices=["vulnerable", "hardened"], default="vulnerable")
    parser.add_argument("--disclose-url", choices=["yes", "no"], default="yes",
                         help="Whether a successful (vulnerable-mode) upload's response discloses a URL. "
                              "'no' reproduces the MEDIUM-severity case (accepted, URL not disclosed).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()

    handler = make_handler(args.mode, args.disclose_url == "yes", args.host, args.port)
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"upload_fixture: mode={args.mode} disclose_url={args.disclose_url} "
          f"listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
