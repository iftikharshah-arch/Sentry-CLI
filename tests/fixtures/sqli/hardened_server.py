"""
Hardened counterpart of vulnerable_server.py in this same directory --
same schema, same seeded data, same two endpoints (`/users`, `/health`),
but the query is parameterized instead of string-interpolated. This is
the "should produce zero SQLi findings" control: every payload that
succeeds against vulnerable_server.py should do nothing interesting
here.

## The fix

`cursor.execute("SELECT id, username FROM users WHERE id = ?", (id_value,))`
-- the placeholder `?` is bound by sqlite3's own C-level parameter
binding, never concatenated into the SQL text, so there is no SQL
text for an injected payload to alter. Additionally (defense in depth,
not required for the fix itself): `id_value` is validated as an
integer before use, so a payload like `1 OR 1=1` is rejected as bad
input (400) rather than ever reaching the database at all.

## Known-safe requests (every one of these should be safe here)

- `GET /users?id=1` -> exactly one row, same as the vulnerable version.
- `GET /users?id=1 OR 1=1` -> `400 Bad Request` (fails integer
  validation) -- the vulnerable version returns all 3 rows for this
  exact input; this is the single clearest side-by-side comparison a
  scanner's accuracy test should make.
- `GET /users?id=1 UNION SELECT 99, secret FROM users--` -> `400 Bad
  Request`, same reason.
- `GET /users?id=nonsense'` -> `400 Bad Request` with a plain, generic
  "invalid id" message -- no raw database error text, no query text,
  reaches the response body (contrast with the vulnerable version's
  error-based SQLi signal).
"""

from __future__ import annotations

import sqlite3
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

DB = sqlite3.connect(":memory:", check_same_thread=False)


def _seed_db() -> None:
    cur = DB.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER, username TEXT, secret TEXT)")
    cur.execute("DELETE FROM users")
    cur.executemany(
        "INSERT INTO users (id, username, secret) VALUES (?, ?, ?)",
        [
            (1, "alice", "alice-secret-do-not-leak"),
            (2, "bob", "bob-secret-do-not-leak"),
            (3, "carol", "carol-secret-do-not-leak"),
        ],
    )
    DB.commit()


_seed_db()


class HardenedSQLiHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        pass

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)

        if parsed.path == "/health":
            self._respond(200, "ok\n", content_type="text/plain")
            return

        if parsed.path != "/users":
            self._respond(404, "not found\n", content_type="text/plain")
            return

        query_params = parse_qs(parsed.query)
        raw_id = query_params.get("id", [""])[0]

        # Defense-in-depth validation -- not strictly required for the
        # SQLi fix itself (parameterization alone is sufficient), but a
        # realistic hardened endpoint also validates its input shape.
        try:
            id_value = int(raw_id)
        except (TypeError, ValueError):
            self._respond(400, "invalid id\n", content_type="text/plain")
            return

        # THE FIX: `?` placeholder, bound by sqlite3 itself -- never
        # concatenated into the SQL text.
        cur = DB.cursor()
        cur.execute("SELECT id, username FROM users WHERE id = ?", (id_value,))
        rows = cur.fetchall()

        lines = [f"{row[0]}\t{row[1]}" for row in rows]
        body = "\n".join(lines) + ("\n" if lines else "")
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

    with ManagedServer(HardenedSQLiHandler, port=8902) as server:
        server.serve_forever_blocking()
