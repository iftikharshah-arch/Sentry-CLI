"""
Deliberately SQLi-vulnerable fixture server -- stdlib only
(`http.server` + `sqlite3`, both stdlib, no pip installs). See
`tests/fixtures/README.md` for what this directory is for and why it
exists (Tier 2 -- no network/Docker in this sandbox).

## The vulnerability

`GET /users?id=<value>` builds its SQL query via plain f-string
interpolation of `id` directly into the query text -- the textbook
error/boolean/UNION-based SQLi pattern, equivalent to what a real
scanner's `sqli_scanner.py` targets. No parameterization, no input
validation.

## In-memory database

A fresh in-memory `users(id INTEGER, username TEXT, secret TEXT)`
table is created and seeded on every server start (see `_seed_db()`)
-- three rows, ids 1-3, with an obviously-fake `secret` column
included specifically so a UNION-based payload can prove it read data
it shouldn't have (real evidence a scanner/tester can check for in the
response body, not just "the query succeeded").

## Known-vulnerable requests (ground truth for accuracy testing)

- `GET /users?id=1` -> exactly one row (id=1), baseline/legitimate use.
- `GET /users?id=1 OR 1=1` -> all 3 rows returned (classic boolean-
  based SQLi -- injected `OR 1=1` makes the WHERE clause always true).
- `GET /users?id=1 UNION SELECT 99, secret FROM users--` -> response
  body contains a row whose second column is a real `secret` value
  from the table (e.g. `99  alice-secret-do-not-leak`), proving UNION-
  based data exfiltration, not just "the response changed." (The
  query only has 2 columns -- `id, username` -- so the UNION's SELECT
  must also have exactly 2 to be valid SQL; that's why the injected
  secret lands in the position the `username` column would normally
  occupy, rather than a 3rd column.)
- `GET /users?id=nonsense'` (unbalanced quote/syntax error) -> HTTP 500
  with the raw `sqlite3.OperationalError` message in the body --
  error-based SQLi signal (exact wording varies by SQLite version,
  e.g. `unrecognized token` vs `near "'"` vs `syntax error`; this
  fixture's response always includes the literal prefix `Database
  error:` immediately before whatever SQLite's own message is, so
  match on that prefix rather than a specific SQLite error string).
  This fixture deliberately does NOT catch and hide that exception,
  because a scanner module that only checks for a clean 200 vs some
  generic 500 (rather than looking at the actual DB-error text) would
  falsely call this a non-finding; the real error text needs to reach
  the response for error-based detection logic to have something real
  to match against.

## Known-safe requests (ground truth for the "expect: silence" leg)

- `GET /users?id=2` -> exactly one row, no anomaly.
- `GET /health` -> `200 ok`, unrelated to the vulnerable parameter.

## What Python's sqlite3 module means for stacked-query payloads

`sqlite3.Cursor.execute()` only accepts a single SQL statement (raises
`ProgrammingError: You can only execute one statement at a time.` on
`;`-separated multiple statements) -- so classic stacked-query payloads
(`id=1; DROP TABLE users--`) will NOT execute a second statement here,
unlike some real database drivers. This is a genuine, documented
limitation of this fixture, not a bug: boolean-based and UNION-based
SQLi both work correctly (see above); stacked-query SQLi cannot be
demonstrated against this particular fixture. If a scanner's stacked-
query detection needs testing, use the Tier 1 Docker targets (DVWA)
instead -- see docker/docker-compose.test-targets.yml.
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


class VulnerableSQLiHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:  # noqa: A003 -- stdlib signature
        pass  # quiet by default; re-enable for debugging if needed

    def do_GET(self) -> None:  # noqa: N802 -- stdlib signature
        parsed = urlparse(self.path)

        if parsed.path == "/health":
            self._respond(200, "ok\n", content_type="text/plain")
            return

        if parsed.path != "/users":
            self._respond(404, "not found\n", content_type="text/plain")
            return

        query_params = parse_qs(parsed.query)
        id_value = query_params.get("id", [""])[0]

        # THE VULNERABILITY: direct string interpolation into SQL text.
        # A real fix is `cursor.execute("... WHERE id = ?", (id_value,))`
        # -- see hardened_server.py in this same directory for exactly
        # that fix, on an otherwise-identical endpoint.
        sql = f"SELECT id, username FROM users WHERE id = {id_value}"

        try:
            cur = DB.cursor()
            cur.execute(sql)
            rows = cur.fetchall()
        except sqlite3.Error as exc:
            # Deliberately NOT swallowed -- see module docstring's
            # "error-based SQLi" section for why the real DB error text
            # needs to reach the response body.
            body = f"Database error: {exc}\nQuery was: {sql}\n"
            self._respond(500, body, content_type="text/plain")
            return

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

    with ManagedServer(VulnerableSQLiHandler, port=8901) as server:
        server.serve_forever_blocking()
