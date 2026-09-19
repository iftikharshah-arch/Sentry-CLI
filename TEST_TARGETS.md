# TEST_TARGETS.md

Ground-truth reference for the shared accuracy-testing environment
(Multi-Claude Task Pack, Prompt 8). Two tiers, pick whichever matches
your sandbox (see the shared task preamble's Step 0):

- **Tier 1, Docker available:** `docker/docker-compose.test-targets.yml`
  (real DVWA/Juice Shop/WebGoat + a hardened baseline — this section
  of the doc).
- **No Docker, but Python execution works (includes most Tier 2
  sandboxes):** `tests/fixtures/` (stdlib-only vulnerable/hardened
  server pairs — see that directory's own `README.md` for the full
  table). **This was actually built AND run in this exact situation**
  — no Docker, no network, `python3` only — see that README for the
  real, executed 15/15-passing smoke-test result and the two real
  bugs it caught along the way.

```
docker compose -f docker/docker-compose.test-targets.yml up --build
```

**Read this before trusting it.** This document was compiled from
each project's own long-standing, publicly documented structure (DVWA
and Juice Shop's vulnerability page layouts in particular have been
stable across many releases), NOT by independently re-running these
containers and re-confirming every path in this sandbox -- this
sandbox has no `docker` binary and no network egress, so nothing below
was actually re-verified against a live instance this session (see
`docker/docker-compose.test-targets.yml`'s header comment for the
exact commands/output that confirmed that constraint). Treat every row
below as a **documented starting point, not independently confirmed
ground truth**, per the shared preamble's rule 2 ("ground truth or it
didn't happen") -- whoever first actually runs this environment should
confirm each path against the real running version and correct this
file if anything's drifted (image tags aren't pinned to a specific
digest below, so upstream changes are possible).

---

## DVWA -- http://127.0.0.1:8081/

**First-run setup required** (see `docker-compose.test-targets.yml`'s
own comment): visit `/setup.php`, click "Create / Reset Database",
then log in (default `admin` / `password`).

DVWA's "Security" tab controls a difficulty level (`low` / `medium` /
`high` / `impossible`) that changes whether each page's vulnerability
is actually exploitable. **Record which level was set for each
accuracy run** -- a module correctly reporting nothing at `impossible`
is not a false negative.

| Path (under `/vulnerabilities/`) | Class | Notes |
|---|---|---|
| `sqli/` | SQLi (GET, `id` param) | classic error/UNION-based at `low` |
| `sqli_blind/` | Blind SQLi | boolean-based at `low` |
| `xss_r/` | Reflected XSS | `name` param |
| `xss_s/` | Stored XSS | guestbook form |
| `exec/` | OS command injection | ping-target field |
| `csrf/` | CSRF | password-change form, no token at `low` |
| `upload/` | Unrestricted file upload | not in this task pack's scope, noted for completeness |

Non-vulnerable adjacent pages for the "expect: silence" leg of Claude
#1's methodology: DVWA's own static pages (`security.php`,
`instructions.php`) and the login page itself before authentication.

## OWASP Juice Shop -- http://127.0.0.1:8082/

Vulnerable from first boot, no setup step. Juice Shop tracks
"challenges" rather than fixed vulnerable pages, and its own
`/api/Challenges/` endpoint (or the in-app score board at `/#/score-board`,
disabled by default via `NODE_ENV`) is the authoritative, self-
documenting list of what's currently solvable on the exact running
version -- **prefer that live listing over this table** if the two
ever disagree, since Juice Shop's challenge set has changed across
releases more than DVWA's fixed page set has.

Known-stable examples relevant to this task pack's scanner classes:
SQLi login bypass on the login form, reflected/DOM XSS in several
search/product-review inputs, and IDOR-style access to other users'
baskets/orders by manipulating numeric IDs in API calls. Confirm exact
current paths via the score board before treating a specific claim as
ground truth.

## OWASP WebGoat (+ WebWolf) -- http://127.0.0.1:8083/WebGoat, http://127.0.0.1:9091/

Needed specifically for **SSTI, XXE, and Insecure Deserialization**
(Claude #2's task) -- DVWA and Juice Shop don't reliably expose all
three with documented, known-answer endpoints the way WebGoat's
dedicated lesson modules do. Register a local account on first visit
(no external auth). Each lesson is self-grading in the UI (a lesson
shows solved/unsolved state), which is itself useful ground truth: a
scanner claiming a true positive against an unsolved lesson's endpoint
deserves extra scrutiny.

WebWolf (port 9091) is WebGoat's companion callback-capture server,
relevant if any accuracy work needs to confirm an out-of-band
callback (e.g. blind XXE) actually fired.

## hardened-baseline -- https://127.0.0.1:8443/ (HTTP on :8080 redirects to HTTPS)

The "should produce zero findings" control -- see
`docker/test-targets/hardened-baseline/README.md` for the itemized
mapping of every config line to the specific scanner check it defeats,
and for the one **intentional** exception (a self-signed TLS cert,
expected to be the only finding, at medium severity per
`HANDOFF_cliC_integration.md`'s table).

### Expected findings against hardened-baseline

| Module | Expected result |
|---|---|
| `security_header_scanner` | zero findings -- every header it checks is set |
| `tls_scanner` | exactly one finding: self-signed cert, medium severity |
| `technology_scanner` | "nginx" present, version NOT confirmable (`server_tokens off`) -- a version claim here is itself a false positive worth flagging |
| `directory_scanner` / `sensitive_file_scanner` | zero findings -- only `/` and `/health` exist, everything else is a real 404 |
| `sqli_scanner` / `xss_scanner` / `command_injection_scanner` / `csrf_scanner` / `ssrf_scanner` / `idor_scanner` / `open_redirect_scanner` / `xxe_scanner` / `ssti_scanner` / `insecure_deserialization_scanner` | zero findings -- no dynamic content, no forms, no parsers |

## Tier 2 fixtures (`tests/fixtures/`) — quick reference

Full detail lives in `tests/fixtures/README.md` and each fixture's own
module docstring; this is the condensed version.

| Fixture | Vulnerable known-bad request | Expected vulnerable-server result | Expected hardened-server result |
|---|---|---|---|
| `sqli/` | `GET /users?id=1 OR 1=1` | all 3 rows returned | `400` (rejected as non-integer input) |
| `sqli/` | `GET /users?id=1 UNION SELECT 99, secret FROM users--` | a real `secret` value appears in the response | `400` |
| `sqli/` | `GET /users?id=nonsense'` | `500` with raw DB error text (`Database error: ...`) | n/a — same payload is `400` before it ever reaches SQL |
| `xss/` | `GET /search?q=<script>alert(1)</script>` | raw, unescaped `<script>` tag in response body | `&lt;script&gt;...` — HTML-escaped, no raw tag |
| `xxe/` | `POST /parse` with a `SYSTEM "file://..."` entity + reference | referenced file's content appears in response body | `400`, "DOCTYPE not allowed", no disclosure |
| `command_injection/` | `GET /ping?host=localhost; echo MARKER` | `MARKER` appears on its own output line (second command really ran) | entire payload echoed literally on one line (no second command ran) |

Every row above is **`[VERIFIED BY EXECUTION]`** — confirmed via
`python3 tests/fixtures/run_smoke_tests.py`, 15/15 checks passing,
confirmed clean across 5 consecutive runs, in a sandbox with no Docker
and no network egress. See that directory's `README.md` for the full
account, including the two real bugs this execution caught and fixed.

## Out of scope for this shared file

DNS/BIND misconfiguration fixtures (Claude #4's task), authenticated-
area test endpoints for `--auth-config` (Claude #7's task), and any
CVE-specific version-pinned fixtures (Claude #6's task) are each that
task's own responsibility to build -- they need per-task-specific
configuration this shared, general-purpose file shouldn't try to
anticipate. This file covers exactly ground rule 3's named list (DVWA,
Juice Shop, WebGoat, hardened baseline) plus nothing else, so it stays
something every task can reuse without carrying dead weight specific
to one of them.
