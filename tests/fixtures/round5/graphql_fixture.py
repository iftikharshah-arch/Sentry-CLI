#!/usr/bin/env python3
"""
graphql_fixture.py -- small local HTTP fixture exercising the four
synthetic scenarios graphql_scanner.py (Round 4, Prompt 9) is written
to distinguish, along two independent axes:

  --introspection {on,off}
      on  : a query containing `__schema` returns real-looking schema
            data (type names). Expected finding: MEDIUM
            (information-disclosure / hardening-gap framing).
      off : the same query returns a GraphQL error and no schema data.
            Expected finding: none.

  --depth-limit {on,off}
      on  : a single deeply-nested (6-level) query is REJECTED with a
            depth-limit error. Expected finding: none.
      off : the same deeply-nested query gets a normal 200 response
            with no depth-limiting rejection. Expected finding: LOW
            ("possible absence of query depth limiting").

The two axes are independent so all four combinations from the
prompt's test list are directly reachable:
    --introspection on  --depth-limit off  (both findings)
    --introspection on  --depth-limit on   (introspection finding only)
    --introspection off --depth-limit off  (depth finding only)
    --introspection off --depth-limit on   (no findings -- fully hardened)

Stdlib only (http.server + json + a small brace-depth counter -- no
real GraphQL engine). Mounted at every path graphql_scanner.py's
discovery list checks (/graphql, /graphql/console, /api/graphql,
/v1/graphql) so discovery succeeds regardless of which convention the
runner points the scanner at.

Usage:
    python3 graphql_fixture.py --introspection on  --depth-limit off --port 8003
    python3 graphql_fixture.py --introspection off --depth-limit on  --port 8004
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_GRAPHQL_PATHS = {"/graphql", "/graphql/console", "/api/graphql", "/v1/graphql"}

# Bounded, fake-but-plausible type list -- exactly what a real
# introspection-enabled endpoint would leak, kept short deliberately
# (graphql_scanner.py's own raw_data cap is ~30 with "N more omitted",
# so this list is sized to exercise that cap boundary).
_FAKE_SCHEMA_TYPES = [
    "Query", "Mutation", "User", "Account", "Order", "Product", "Invoice",
    "Address", "Session", "Role", "Permission", "AuditLog", "ApiKey",
    "Webhook", "Subscription", "PaymentMethod", "Cart", "CartItem",
    "Category", "Review", "Notification", "Team", "Organization",
    "Membership", "Invitation", "File", "Comment", "Tag", "Report",
    "Setting", "String", "Int", "Boolean", "ID", "Float",
]

_DEPTH_LIMIT_THRESHOLD = 5  # a query nested >= this many `{` levels is "deep"


def _max_brace_depth(query: str) -> int:
    depth = 0
    max_depth = 0
    for ch in query:
        if ch == "{":
            depth += 1
            max_depth = max(max_depth, depth)
        elif ch == "}":
            depth = max(0, depth - 1)
    return max_depth


def make_handler(introspection_on: bool, depth_limit_on: bool):
    class Handler(BaseHTTPRequestHandler):
        server_version = "GraphQLFixture/1.0"

        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path in _GRAPHQL_PATHS:
                self._json(200, {"message": "GraphQL endpoint. Use POST with a JSON {\"query\": ...} body."})
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            if self.path not in _GRAPHQL_PATHS:
                self.send_response(404)
                self.end_headers()
                return

            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            try:
                payload = json.loads(raw_body or b"{}")
            except json.JSONDecodeError:
                self._json(400, {"errors": [{"message": "Malformed JSON body."}]})
                return

            query = str(payload.get("query", ""))

            if "__schema" in query:
                if introspection_on:
                    self._json(200, {
                        "data": {
                            "__schema": {
                                "types": [{"name": name} for name in _FAKE_SCHEMA_TYPES]
                            }
                        }
                    })
                else:
                    self._json(
                        200,
                        {"errors": [{"message": "GraphQL introspection is not allowed in production."}]},
                    )
                return

            depth = _max_brace_depth(query)
            if depth >= _DEPTH_LIMIT_THRESHOLD:
                if depth_limit_on:
                    self._json(
                        400,
                        {"errors": [{"message": f"Query exceeds maximum allowed depth of {_DEPTH_LIMIT_THRESHOLD - 1}."}]},
                    )
                else:
                    # No depth limiting: server happily resolves the
                    # deep, small-payload query and returns a normal shape.
                    self._json(200, {"data": {"result": "ok", "note": "no depth limit enforced"}})
                return

            # A plain, shallow, non-introspection query.
            self._json(200, {"data": {"hello": "world"}})

        def _json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--introspection", choices=["on", "off"], default="on")
    parser.add_argument("--depth-limit", choices=["on", "off"], default="off")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8003)
    args = parser.parse_args()

    handler = make_handler(args.introspection == "on", args.depth_limit == "on")
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"graphql_fixture: introspection={args.introspection} depth_limit={args.depth_limit} "
          f"listening on http://{args.host}:{args.port} (paths: {sorted(_GRAPHQL_PATHS)})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
