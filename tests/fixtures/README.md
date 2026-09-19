# tests/fixtures/ — Tier 2 stdlib-only vulnerable/hardened test targets

Companion to `docker/docker-compose.test-targets.yml` (Tier 1). Use
**this** directory instead when Docker isn't available, but Python
execution is fine — no `pip install`, no network, no Docker required
to build or run any of it. Everything here is pure Python 3 stdlib
(`http.server`, `sqlite3`, `xml.etree`, `subprocess`, `html`).

## Which one should I use?

| Situation | Use |
|---|---|
| Docker available | `docker/docker-compose.test-targets.yml` (real DVWA/Juice Shop/WebGoat — broader coverage, closer to real-world targets) |
| No Docker, but `python3` works | This directory |
| Can't even run `python3` (pure Tier 2, no execution at all) | Read this directory's source directly and reason through it — see each file's docstring for exact expected request/response pairs to trace by hand |

## What's here

Four vulnerability classes, each as a `vulnerable_server.py` /
`hardened_server.py` pair with an identical schema/endpoint shape so
the *only* difference between the two is the actual fix:

| Directory | Class | Vulnerable pattern | Fix |
|---|---|---|---|
| `sqli/` | SQL injection | f-string into SQL text | `?` parameterized query + int validation |
| `xss/` | Reflected XSS | raw string interpolation into HTML | `html.escape()` + CSP header |
| `xxe/` | XXE (see important caveat below) | hand-rolled external entity substitution before parsing | reject any `<!DOCTYPE` outright |
| `command_injection/` | OS command injection | `shell=True` + string interpolation | `shell=False` + argument list |

Each fixture's own module docstring documents its exact
known-vulnerable and known-safe requests — the ground truth for
computing precision/recall against it.

## Running a single fixture standalone

```
python3 tests/fixtures/sqli/vulnerable_server.py
```

Serves on a fixed local port (see the bottom of each file — 8901–8908,
one per server) until Ctrl+C. Point a scanner module (once Tier 1 is
available) or a manual `curl`/`urllib` request at it directly.

## Running the whole suite's self-check

```
python3 tests/fixtures/run_smoke_tests.py
```

Starts all 8 servers (in-process, background threads, ephemeral
ports), sends the exact known-vulnerable/known-safe requests each
fixture's own docstring documents, and asserts the response matches.
**This was actually run in the sandbox this was authored in — 15/15
checks passed, confirmed clean across 5 consecutive runs** (this
sandbox has no Docker/network but does have a working `python3`, and
loopback networking works even with outbound network access
disabled — confirmed directly before relying on it). Two real bugs
were caught and fixed by this exact process before it reached a clean
run: a URL-encoding bug in the test client itself
(`http.client.InvalidURL` on an unescaped space in a query string) and
a UNION-based SQLi payload with a column-count mismatch against the
fixture's 2-column base query. Neither would have been caught by
reading the source alone — this is the concrete argument for why
Tier 2 should still execute whatever it can, per the shared task
preamble's Step 0.

## What this does and doesn't prove

Running `run_smoke_tests.py` proves the fixture servers themselves
behave exactly as documented — real HTTP requests, real responses,
real assertions, all executed. It does **not** prove anything about
the actual `vulnscan` scanner modules
(`app/engine/scanners/sqli_scanner.py` etc.) — those still can't be
imported in a sandbox without `httpx`/`pydantic` installed. Once a
Tier 1 environment is available: start any fixture standalone (as
above), point the real scanner module at it, and confirm the
scanner's own findings match this directory's documented ground
truth.

## Important caveat: the XXE fixture

Python's real stdlib XML parsers (`xml.etree.ElementTree`,
`xml.dom.minidom`, `xml.sax`) do **not** resolve external entities by
default and are not vulnerable to classic XXE out of the box. The
`xxe/` fixture works by deliberately hand-rolling entity substitution
*before* handing text to the (safe) standard parser, specifically to
reproduce the vulnerability class for testing purposes — it does not
reflect an actual bug in Python's stdlib. See `xxe/vulnerable_server.py`'s
own docstring for the full explanation and what a genuinely
vulnerable real-world parser configuration looks like instead
(`lxml` with `resolve_entities=True`, WebGoat's XXE lesson in the
Tier 1 Docker environment, etc.).

## Safety note: the command_injection fixture is a REAL vulnerability

Unlike the other three, `command_injection/vulnerable_server.py` uses
genuine `shell=True` with no restriction on what shell metacharacters
can do — this is a real, unrestricted command execution risk, not a
simulation. Only run it on a disposable/isolated machine, container,
or VM. See that file's own docstring for the full warning and for
safe (non-destructive) example payloads to test with.

## Status

Built and directly executed in a sandbox with no Docker and no
network egress but a working `python3` — see `HANDOFF_claude8_
module_skip_and_test_harness.md` for the full account, including the
two bugs this execution caught and fixed before the suite went clean.
`[VERIFIED BY EXECUTION]` for the fixtures themselves;
`[REASONED, NOT EXECUTED — NEEDS TIER 1 RE-VERIFICATION]` for whether
the real vulnscan scanner modules produce correct findings against
them, which still needs a Tier 1 pass.
