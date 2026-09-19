# Local fixture apps — upload, GraphQL, session-cookie behavior

Three small, dependency-free (Python stdlib only) local HTTP fixtures,
one per new Round 4 scanner module that needed something to point at
besides synthetic mocked responses. Each is a single script, started
with a couple of flags, listening on `127.0.0.1`. No Docker, no real
target, no persistence beyond an in-memory dict for the lifetime of
the process.

These are meant to be driven by whatever shared fixture runner/CI job
wraps them (start fixture → point the relevant scanner module's
`ScanContext.target_value`/`resolved_ip` at `127.0.0.1:<port>` → assert
on the resulting `ModuleResult.findings`). Nothing here wires into
`tests/`, `docker/test-targets/`, or CI itself — that harness is being
built separately, per the request.

## 1. `upload_fixture.py` → `file_upload_scanner.py` (Prompt 6)

```
python3 upload_fixture.py --mode vulnerable [--disclose-url yes|no] --port 8001
python3 upload_fixture.py --mode hardened                            --port 8002
```

| Mode | Dangerous ext (`.php`, `.asp`, `.jsp`, ...) | Response |
|---|---|---|
| `vulnerable`, `--disclose-url yes` (default) | Accepted verbatim | 200, body includes a real `url=http://host:port/uploads/<name>` |
| `vulnerable`, `--disclose-url no` | Accepted verbatim | 200, body has no URL/path |
| `hardened` | Renamed to `.txt` before storage | 200, body says `filename sanitized: 'test.php' -> 'test.txt'`, URL (if any) points at the sanitized name, never `.php` |
| `hardened`, safe extension (`.txt`, `.jpg`, ...) | n/a | Accepted as-is, same as vulnerable mode for safe files |

**Expected `file_upload_scanner.py` findings:**
- `vulnerable` + URL disclosed → **HIGH**.
- `vulnerable` + `--disclose-url no` → **MEDIUM**.
- `hardened` → **no finding**; `raw_data` should show the sanitization
  that was observed (renamed extension), per the prompt's "note in
  raw_data what defense WAS observed" instruction.

Endpoints: `GET /` (upload form for discovery), `POST /upload`
(multipart handler), `GET /uploads/<name>` (serves back whatever was
stored — the scanner is explicitly told not to visit this per Prompt
6 item 2b; it's here only for a human to sanity-check the fixture).

Test payload used when smoke-testing by hand: a file named `test.php`
whose entire content is the plain-text marker string
`vulnscan-file-upload-test-<token>` — never anything with real
executable logic, matching the prompt's inert-content requirement.

## 2. `graphql_fixture.py` → `graphql_scanner.py` (Prompt 9)

```
python3 graphql_fixture.py --introspection on|off --depth-limit on|off --port 8003
```

Two independent flags cover all four scenarios the prompt's test list
asks for. Mounted at every path `graphql_scanner.py`'s discovery list
checks: `/graphql`, `/graphql/console`, `/api/graphql`, `/v1/graphql`.

| `--introspection` | Query with `__schema` | Expected finding |
|---|---|---|
| `on` | Returns real-looking schema (34 fake type names, under the scanner's ~30-cap-plus-"N more omitted" boundary) | **MEDIUM** (info-disclosure/hardening-gap framing) |
| `off` | Returns `{"errors": [...]}`, no schema data | none |

| `--depth-limit` | A single 6-level-nested query (e.g. `{a{b{c{d{e{f}}}}}}`) | Expected finding |
|---|---|---|
| `off` | Normal 200 response, no rejection | **LOW** ("possible absence of query depth limiting") |
| `on` | 400 with a depth-exceeded error message | none |

Non-introspection, shallow queries always get a boring
`{"data": {"hello": "world"}}` — useful as a "definitely nothing to
find here" control case.

## 3. `session_fixture.py` → `session_security_scanner.py` (Prompt 7)

```
python3 session_fixture.py --mode weak   --port 8005
python3 session_fixture.py --mode strong --port 8006
```

| Mode | Fresh session values (no cookie jar) | Value after `POST /login` |
|---|---|---|
| `weak` | Sequential integers from a shared counter (`1000`, `1001`, `1002`, ...) — short, obviously non-random | **Unchanged** — same value kept across the login attempt |
| `strong` | `secrets.token_urlsafe(32)` — 43 chars, cryptographically random, different every request | **Regenerated** — a brand-new random value replaces the old one |

**Expected `session_security_scanner.py` findings:**
- `weak` — predictable-token check: **HIGH** (literally incrementing
  integers, not just "looks short" — the strongest case the prompt
  names). Fixation check: **MEDIUM** (session ID persists unchanged
  across the authentication attempt).
- `strong` — no finding on either check: values are high-entropy and
  distinct per request, and a fresh value is issued on login.

Endpoints: `GET /` and `GET /login` (the latter carries a
`method=post action=/login` form with `username`/`password` inputs,
for csrf_scanner-style form discovery), `POST /login` (credentials are
read but never actually checked — this fixture is only about
session-token handling, not auth logic). Every response that lacks an
existing `sessionid` cookie issues a fresh one, so 3–5 separate
requests with no cookie jar reproduce exactly the sampling the
predictable-token check wants.

## Notes for the runner

- All three scripts print their bind address/mode on startup and run
  in the foreground (`server.serve_forever()`); the runner should
  background/manage each process itself and pick free ports.
- `Ctrl-C` / `SIGINT` shuts each one down cleanly.
- No TLS, no auth in front of any fixture — these are meant to run
  only on `127.0.0.1` for local scanner-module testing, never exposed.
- None of the "vulnerable" behaviors do anything actually dangerous:
  the upload fixture never executes uploaded content (it's not even
  written to disk, just held in an in-memory dict for the process
  lifetime), the GraphQL fixture has no real schema or resolvers
  behind it, and the session fixture never validates credentials.
