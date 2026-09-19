# Multi-Claude Task Pack: Accuracy Hardening + Professionalization

How to use this file: give **every** Claude the "SHARED PREAMBLE" below,
plus its own numbered task. Do not give any Claude another Claude's task
section — they should stay in their lane. Each Claude is expected to
produce a `HANDOFF_claudeN_<topic>.md` in the repo root when done,
following the same style as the existing `HANDOFF_*.md` files already in
this project (summary, what was changed/found, how it was verified,
what was explicitly NOT done and why).

After all 9 finish, a final gatekeeper/integration pass is required
before anything ships — see the note at the very end of this file.

---

## SHARED PREAMBLE (paste into every Claude, before its individual task)

You are one of 9 Claude instances working in parallel on the same
codebase — a Python-based vulnerability scanning tool (CLI + engine,
23 scanner modules, FastAPI backend). The project's own docs
(`HANDOFF_*.md` files in the repo) show it has already been built this
way across multiple rounds, with a final gatekeeper reconciling all
submissions — you're continuing that established process, not
inventing a new one.

**Your top priority is correctness, not features.** A scanning tool
that reports vulnerabilities that aren't there (false positives) or
misses ones that are there (false negatives) is actively harmful to
whoever relies on it. Every other improvement is secondary to this.

### Step 0 — figure out which tier your sandbox is in (do this first, before anything else)

This project's scanner code depends on `httpx`, `dnspython`, `pydantic`
(runtime) and `typer`, `rich` (CLI). Some of you may be in sandboxes
with no outbound network access at all, which means these can't be
installed — and since `app/engine/scanners/http_client.py` imports
`httpx` at module level, **most scanner modules can't even be
imported** without it, not just "run against a real target."

Run this before doing anything else in your task:

```
pip install -e .[cli] --break-system-packages
python3 -c "import httpx, dns, pydantic, typer, rich; print('TIER 1')"
```

**If that succeeds → you are in TIER 1.** Proceed normally: install the
real project, import and run real scanner code, use real local test
servers. This is the preferred, fully-verified path — use it whenever
you can.

**If `pip install` fails (no network, no PyPI access) → you are in
TIER 2.** You cannot import most scanner modules at all, not just
"can't hit a live target." Your task shifts from *execution-verified*
to *reasoning-verified*: read the actual source line-by-line, trace
exactly what each request/response/exception path does, and write out
your analysis as if you were about to test it — including the exact
test code and fixture you'd run — but **do not present unexecuted
reasoning as a confirmed result.** Every claim in a Tier 2 handoff
must be labeled `[VERIFIED BY EXECUTION]` or `[REASONED, NOT EXECUTED —
NEEDS TIER 1 RE-VERIFICATION]`. This isn't a downgrade to skip — a
careful Tier 2 source read still catches real bugs (e.g. an `except
Exception: pass` that silently swallows a real error and reports "no
vulnerability found") — it's just weaker evidence than actually running
it, and the gatekeeper needs to know which is which.

State which tier you're in as the very first line of your handoff.

### Ground rules for all 9 of you

1. **Stay inside your assigned file list.** Your task section below
   names the exact files you own. Do not edit files outside that list.
   If you believe a change outside your scope is required, stop and
   document it in your handoff as a flagged recommendation instead of
   making the edit — do not silently expand scope.

2. **Ground truth or it didn't happen.** Any claim that a finding is a
   true positive, false positive, or false negative must be backed by
   the actual evidence: the real request sent, the real response
   received, the real payload that reflected/executed, or the real
   config that was missing. "I'm confident this would trigger it" is
   not evidence. If you cannot reproduce something directly, say so
   explicitly rather than asserting it.

3. **Test only against local/self-hosted, deliberately-vulnerable or
   deliberately-hardened targets that you stand up yourself** —
   never against real third-party sites on the internet, even ones
   that "look like test sites."

   - **Tier 1 (Docker available):** use known intentionally-vulnerable
     apps (OWASP Juice Shop, DVWA, WebGoat) plus a plain, correctly
     hardened nginx/Apache instance as your "should find nothing"
     control.
   - **Tier 1, no Docker but Python/network is fine, or Tier 2 with no
     execution at all:** use the stdlib-only fixture servers Claude #8
     is building in `tests/fixtures/` (see #8's task below) instead —
     small `http.server`/`sqlite3`-based servers with one deliberate,
     documented vulnerability each, plus a hardened counterpart of
     each for the zero-findings control. No pip installs, no Docker,
     no internet required to build or run these. If you're Tier 2 and
     can't execute even these, read #8's fixture source directly and
     reason through what a run against it would produce (see Step 0).

   Either way, this gives you a documented, known-answer vulnerability
   list, so you can actually compute precision/recall instead of
   guessing.

4. **Determinism is a correctness requirement.** Run every module you
   touch **at least 5 times** against the same static target and
   confirm the findings are identical run-to-run (aside from
   timestamps/scan IDs). Any run-to-run variance is a bug to report,
   not statistical noise to average away.

5. **Test failure paths, not just the happy path.** For every module
   you review, deliberately test: connection timeouts, malformed/
   truncated HTTP responses, unexpected status codes, and network
   errors. A module that silently swallows an exception and reports
   "no vulnerability found" instead of "this check could not run" is
   producing a false negative — flag this explicitly, it's one of the
   most common and dangerous bugs in scanners like this.

6. **Report format.** For every module you accuracy-test, produce a
   table with: module name, target used, number of runs, true
   positives, false positives, false negatives, non-determinism
   observed (yes/no), and silent-failure risk observed (yes/no). Back
   every non-zero FP/FN count with the concrete evidence from rule 2.

7. **No fabricated confidence.** If you're not sure whether something
   is a true or false positive (e.g. it depends on the target's real
   configuration and you can't verify it in your test environment),
   say that plainly rather than picking an answer to make the report
   look complete.

8. **Don't touch other Claudes' files even to "help."** If two of you
   need the same shared file (e.g. `base.py`, `runner.py`, or
   `registry.py`), that's called out explicitly in the relevant task
   sections below — coordinate via clearly separated, minimal diffs
   and flag the overlap in your handoff rather than resolving it
   unilaterally.

9. When done, write `HANDOFF_claudeN_<short-topic>.md` in the repo
   root (replace N with your number) summarizing: what you changed,
   what you tested and how, exact FP/FN numbers with evidence, what
   you deliberately did NOT do and why, and any cross-cutting issues
   you noticed outside your scope that the gatekeeper should know
   about.

---

## Claude #1 — Injection scanner accuracy: SQLi, XSS, Command Injection

**Files you own:**
`app/engine/scanners/sqli_scanner.py`,
`app/engine/scanners/xss_scanner.py`,
`app/engine/scanners/command_injection_scanner.py`,
plus their corresponding tests in
`tests/unit/test_sqli_scanner.py`, `tests/unit/test_sqli_xss_scanners.py`.

**Do Step 0 (tier check) from the shared preamble first** — it decides
whether you use real DVWA/Juice Shop (Tier 1 + Docker), Claude #8's
stdlib fixtures (Tier 1, no Docker), or source-reading only (Tier 2).
This tier note applies identically to Claudes #2–6 below; they won't
repeat it, but do the same check before starting.

**Task:**
Stand up DVWA and/or Juice Shop locally, or use Claude #8's shared
fixtures if Docker isn't available (both have known, documented
SQLi/XSS/command-injection endpoints/vulnerabilities). Run each of the
3 modules at least 5 times against:
- the vulnerable endpoints (expect: correct detection)
- adjacent non-vulnerable endpoints on the same app (expect: silence)
- the hardened clean-baseline target (expect: zero findings)

For each detected finding, capture the actual payload sent and the
actual response evidence (error message, reflected script, command
output, timing difference for blind cases) that justifies calling it
a true positive. For anything the module reports that you can't
independently confirm exploits, mark it a suspected false positive and
explain why. For any documented DVWA/Juice Shop vulnerability the
module fails to find, mark it a false negative and dig into why
(payload list too narrow? response-matching logic too strict? silently
caught exception?).

Also specifically check: does the module distinguish between
different confidence levels (e.g. error-based vs blind SQLi), and is
that confidence level actually justified by what was observed?

---

## Claude #2 — Injection scanner accuracy: SSTI, XXE, Insecure Deserialization

**Files you own:**
`app/engine/scanners/ssti_scanner.py`,
`app/engine/scanners/xxe_scanner.py`,
`app/engine/scanners/insecure_deserialization_scanner.py`,
and their tests under `tests/unit/`.

**Task:**
Same methodology as Claude #1's task (read it for the shared approach)
but for these 3 lower-frequency-but-high-severity vulnerability
classes. These are harder to get realistic test targets for — if
DVWA/Juice Shop/WebGoat don't have a real instance of one of these
(e.g. XXE is uncommon in modern targets), build a minimal, clearly
-labeled deliberately-vulnerable test fixture yourself (a small local
Flask/FastAPI app with one intentionally vulnerable endpoint, e.g. an
XML parser with external entities enabled) and document exactly why
you built it and what it proves.

Be especially careful here about false positives — these scanners
often work by sending a payload and checking for indirect side
effects (timing, callback pings, subtle response differences), which
is inherently more prone to false positives than a direct reflection
check. Explicitly test what happens against a target that's slow or
flaky for unrelated reasons (e.g. artificial network latency) and
confirm the module doesn't mistake that for a positive.

---

## Claude #3 — Access-control / request-forgery scanner accuracy: CSRF, SSRF, IDOR, Open Redirect

**Files you own:**
`app/engine/scanners/csrf_scanner.py`,
`app/engine/scanners/ssrf_scanner.py`,
`app/engine/scanners/idor_scanner.py`,
`app/engine/scanners/open_redirect_scanner.py`,
and their tests.

**Also read (do not edit):** `app/engine/security/target_validation.py`
— your SSRF scanner testing must confirm it never causes the *tool
itself* to make a genuinely dangerous outbound request (e.g. to
internal/link-local ranges) outside of your own controlled test
environment; treat any way to bypass `target_validation.py`'s
allowlist checks as a serious finding, not just a scanner accuracy
note.

**Task:**
Same evidence/determinism/failure-path methodology as above. IDOR and
CSRF checks are especially prone to false positives if the module
infers a vulnerability from response similarity/status codes alone
rather than confirming actual unauthorized access to different data —
specifically test this: create two distinct authenticated sessions/
users in your test app with genuinely different private data, and
confirm the module is actually proving cross-user access rather than
just noticing "the endpoint didn't 403."

---

## Claude #4 — Network/transport scanner accuracy: DNS, Port, Service, TLS

**Files you own:**
`app/engine/scanners/dns_scanner.py`,
`app/engine/scanners/port_scanner.py`,
`app/engine/scanners/service_scanner.py`,
`app/engine/scanners/tls_scanner.py`,
and their tests.

**Task:**
These are the modules most likely to have environment-dependent false
results (firewalls, rate limiting, slow networks causing timeouts that
get misreported as "closed" or "no TLS issues"). Specifically test:
- A target with some ports open, some closed, some filtered (simulate
  with local Docker containers / iptables rules) — confirm the module
  correctly distinguishes closed vs filtered vs timeout, and doesn't
  silently report "closed" for what was actually "no response
  received in time."
- TLS certs that are expired, self-signed, hostname-mismatched, and
  valid — confirm against the severity table already documented in
  `HANDOFF_cliC_integration.md` (expired/mismatch = high, self-signed/
  untrusted-chain/not-yet-valid = medium) and flag if reality doesn't
  match that table anymore.
- DNS: a domain with intentionally misconfigured records (open zone
  transfer if you can safely test one in a local BIND container, weak
  SPF/DMARC) vs a correctly configured one.

Run each 5+ times; network-facing modules are exactly the kind that
tend to be non-deterministic under real conditions, so this
determinism check matters most here.

---

## Claude #5 — Recon/fingerprinting scanner accuracy: Directory, Sensitive File, Robots, Technology, Header, Security Header

**Files you own:**
`app/engine/scanners/directory_scanner.py`,
`app/engine/scanners/sensitive_file_scanner.py`,
`app/engine/scanners/robots_scanner.py`,
`app/engine/scanners/technology_scanner.py`,
`app/engine/scanners/header_scanner.py`,
`app/engine/scanners/security_header_scanner.py`,
`app/engine/scanners/wordlists.py`,
and their tests.

**Task:**
Same methodology. Specific known failure modes to hunt for:
- Wildcard/soft-404 responses (server returns 200 for every path
  instead of a real 404) causing directory/sensitive-file scanners to
  report every wordlist entry as a hit — this is a classic, very
  common false-positive source. Deliberately configure a test server
  to do this and confirm the module detects and handles it rather
  than flooding the report.
- Technology fingerprinting: confirm version detection against apps
  with known, verifiable versions rather than guessing from generic
  headers alone; flag any technology/version claim the module makes
  that you can't confirm from direct evidence.
- Re-verify the security-header summary-count fix and TLS severity
  fix described in `HANDOFF_cliC_integration.md` are still correct
  after any other changes land — you and Claude #4 should coordinate
  if TLS-related severity questions come up, since ownership is split
  across you two.

---

## Claude #6 — API/Email/CVE-correlation scanner accuracy

**Files you own:**
`app/engine/scanners/api_security_scanner.py`,
`app/engine/scanners/email_security_scanner.py`,
`app/services/cve_intelligence/` (correlator, version_matching, cpe_mappings.json),
and their tests.

**Task:**
Same methodology. CVE correlation is a distinct kind of accuracy risk:
a false positive here means telling someone they have a specific CVE
they don't actually have, which is reputationally worse than a generic
"missing header" false positive. Specifically test version-matching
against:
- Software versions that are genuinely vulnerable to a known CVE
  (confirm the CVE ID and CPE match are both correct, not just "some
  CVE got attached")
- Versions just above/below a vulnerable range (off-by-one version
  matching bugs are common and worth specifically probing)
- Software the scanner can't confidently version-fingerprint at all —
  confirm it says "unknown"/reports lower confidence rather than
  guessing a version and then confidently attaching a CVE to the
  guess.

---

## Claude #7 — Wire up the two half-finished flags: `--auth-config` and `--rate-limit`

**Files you own:**
`app/cli/auth.py`, `app/cli/throttle.py`, `app/engine/scanners/base.py`
(coordinate with Claude #8, who also touches this file — see below),
`app/engine/scanners/http_client.py`,
and every individual scanner module's HTTP-request code (read-only
survey first, then minimal targeted edits only where needed to
actually consume `context.auth_headers`/`context.auth_cookies`/
`context.rate_limiter`).

**Do Step 0 (tier check) from the shared preamble first.**

**Task:** Per `app/cli/main.py`'s own docstring, `--auth-config` is
resolved into `ScanContext.auth_headers`/`auth_cookies` but "NOT yet
consumed by any individual scanner module's own request code," and
`--rate-limit` is attached to `ScanContext.rate_limiter` but similarly
unconsumed. Fix this: every scanner module that makes outbound HTTP
requests should actually apply auth headers/cookies and respect the
rate limiter when they're set. This is a correctness issue, not a
nice-to-have — right now those flags silently do nothing, which is
its own kind of false negative (an authenticated area a scanner could
have checked, wasn't).

**Tier 1:** add or update unit tests proving each module actually uses
these when configured, and verify against one of Claude #8's fixture
servers with a genuinely authenticated-only endpoint that only becomes
reachable once auth headers are applied.

**Tier 2:** `httpx`/`pydantic` aren't importable, so you can't run the
existing test suite or import most scanner modules directly. Do the
fix by careful source editing and hand-tracing of every call site that
constructs an outbound request, cross-checking against
`http_client.py`'s request-building code so the header/cookie
injection point is structurally correct. Write the unit tests you
would run, but label the whole handoff `[REASONED, NOT EXECUTED —
NEEDS TIER 1 RE-VERIFICATION]` per the shared preamble; this is exactly
the kind of change (touches every scanner's request path) where an
unexecuted "looks right" carries real risk of a typo silently breaking
every module, so flag this loudly for the gatekeeper.

---

## Claude #8 — True skip-before-run for `--modules`/`--exclude-modules`, plus shared test-harness infrastructure

**Files you own:**
`app/cli/module_selection.py`, `app/engine/runner.py` (coordinate with
Claude #7, who also touches related scanner-invocation code —
minimize overlap, flag it if it happens), `app/engine/scanners/base.py`
(shared with #7),
plus: **build and commit `tests/fixtures/` and/or
`docker-compose.test-targets.yml`** (which one depends on your tier —
see below) for the other 8 Claudes/future contributors to reuse
instead of each building one-off environments.

**Do Step 0 (tier check) from the shared preamble first — it decides
which version of task 2 below you do.**

**Task:**
1. Per `app/cli/main.py`'s docstring, `--modules`/`--exclude-modules`
   currently filter results *after* every module has already run,
   rather than skipping unwanted modules before execution. Change this
   to true skip-before-run: excluded modules should never send a
   single request to the target. In Tier 1, verify with a real scan
   that excluded modules produce zero network traffic (e.g. capture
   with tcpdump or a local proxy against your own fixture server) —
   not just that they're absent from the final report. In Tier 2,
   trace the code path by hand and confirm by reading, not by running;
   label it `[REASONED, NOT EXECUTED]` per the shared preamble.

2. Build the shared ground-truth test environment:
   - **If Docker is available:** build
     `docker-compose.test-targets.yml` standing up DVWA + Juice Shop +
     a hardened clean-baseline server, with a `TEST_TARGETS.md`
     documenting exactly what known vulnerability lives at which path
     in each.
   - **If Docker is not available but Python execution is:** build
     `tests/fixtures/` — small, dependency-free (stdlib-only:
     `http.server`, `sqlite3`, `xml.etree`, no pip installs needed)
     local servers, each with exactly one clearly documented,
     deliberately introduced vulnerability (e.g. a string-concatenated
     SQL query, an unescaped-reflection XSS endpoint, an XML parser
     with external entities left enabled, a fake "vulnerable" shell-out
     that only ever runs something harmless like `echo` so it's safe
     to leave running) — plus a hardened counterpart of each that
     should trigger zero findings. Document each fixture's exact
     vulnerability, exact vulnerable path, and exact expected finding
     in `TEST_TARGETS.md`, same as the Docker version would.
   - **If no execution is possible at all (Tier 2):** write the
     fixture source anyway (it costs nothing to write, even if you
     can't run it) and hand it off along with a `TEST_TARGETS.md`
     that's explicit this is unexecuted and needs a Tier 1 pass to
     confirm the fixtures themselves actually behave as documented
     before anyone trusts results measured against them.

   Whichever form it takes, this becomes the shared ground-truth
   reference Claudes #1–6 should converge on using instead of each
   building their own.

---

## Claude #9 — Packaging, distribution, docs, and safety posture

**Files you own:**
`pyproject.toml`, new `README.md` (repo root, user-facing — currently
missing per review), new packaging files (`.deb` control files or a
PyInstaller spec, your call — document the tradeoff), shell-completion
wiring for the Typer app, and a new authorization/scope-confirmation
mechanism for the CLI.

**Do Step 0 (tier check) from the shared preamble first** — packaging
and completion generation both require `typer`/`pip build` to actually
run, so if you're Tier 2, do the file/config edits, document the exact
commands that would verify them (`pip install -e .`, `vulnscan
--install-completion`, `python -m build`), and flag them
`[REASONED, NOT EXECUTED]` for the gatekeeper to run once a networked
environment is available. The README and authorization-gating work
(items 2–3 below) don't require execution and can be done fully in
either tier.

**Task:**
1. Get the CLI to a real "professional tool" distribution story:
   PyPI-publishable package metadata, Typer's built-in shell-completion
   generation wired up, and either a `.deb` or a PyInstaller-built
   standalone binary (pick one, document why).
2. Write the user-facing `README.md` this project doesn't currently
   have: install → `vulnscan scan <target>` → sample output, plus a
   short comparison of what this tool covers vs. Nikto/ZAP.
3. Add an explicit authorization/scope-confirmation step: before
   scanning a target for the first time (or via an
   `--i-have-authorization` flag / first-run prompt), require the user
   to affirmatively confirm they're authorized to scan it. Look at how
   `target_validation.py` already gates SSRF-risky targets for a
   pattern to extend, don't reinvent it. This matters more as the tool
   gets easier to install and hand to more people.
4. Add a `--proxy` flag (Burp/ZAP passthrough support) since that's
   expected of any tool positioned near those two.

---

## After all 9 are done: required gatekeeper pass

Do not merge/ship all 9 submissions directly. Following this project's
own established pattern (see `HANDOFF_cliC_integration.md`'s
"gatekeeper" role), one final pass — by you, or another fresh Claude —
needs to:
- Independently re-verify a sample of each Claude's FP/FN claims
  against the shared test-target environment from Claude #8, rather
  than trusting each handoff's self-reported numbers.
- Resolve the two shared-file overlaps (Claude #7 and #8 both touch
  `base.py`; check for conflicts).
- Confirm nothing that shipped introduced a *new* false positive or
  false negative while fixing others.
