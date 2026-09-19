# HANDOFF: Claude #1 — Injection Scanner Accuracy (SQLi, XSS, Command Injection)

**Tier: 1 (verified by execution).** This sandbox had outbound PyPI
access; installed httpx==0.27.2, dnspython==2.6.1, pydantic==2.9.2,
pydantic-settings, typer, rich directly (editable install via
`pip install -e .[cli]` failed on an unrelated packaging bug — see
"Cross-cutting issue" at the end — installed the pinned versions
directly instead, which is sufficient to import and run the engine).

No shared test harness existed yet from Claude #8 at the time of this
run, so I built minimal stdlib-only fixtures myself
(`tests/fixtures/`-equivalent, listed below). Recommend Claude #8
adopt/extend these into the canonical shared set rather than building
from scratch, to avoid a third divergent version.

## Files/fixtures built for this task

- `vulnerable_server.py` — real SQLite string-concatenation SQLi on
  `?id=`, real unescaped reflection on `?q=`, real `shell=True`
  command execution on `?cmd=`/`?command=`/etc. (127.0.0.1:80)
- `hardened_server.py` — parameterized query, `html.escape()`d
  reflection, no shell-out at all (127.0.0.2:80) — the zero-findings
  control
- `attr_xss_server.py` — `q` reflected into a double-quoted HTML
  attribute instead of the page body, to test context sensitivity
  (127.0.0.3:80)
- `selective_timeout_server.py` — answers control values instantly,
  stalls 15s past the client's 10s timeout on any real probe value —
  to test silent-failure handling (127.0.0.4:80)

All four ran as real local HTTP servers; all scans below are real
`SQLiScanner()`/`XSSScanner()`/`CommandInjectionScanner()` instances
calling `.run(ctx)` against them over real sockets, not mocked.

## Summary table

| Module | Target | Runs | TP | FP | FN | Non-determinism | Silent-failure risk |
|---|---|---|---|---|---|---|---|
| sqli_scanner | vulnerable_server | 5 | 1/1 | 0 | — | No (5/5 identical) | **Yes — see below** |
| sqli_scanner | hardened_server | 1 | — | 0/0 | — | — | — |
| sqli_scanner | attr/boolean case | 1 | — | — | **1 confirmed** | — | — |
| xss_scanner | vulnerable_server | 5 | 1/1 | 0 | — | No (5/5 identical) | Not directly tested |
| xss_scanner | hardened_server | 1 | — | 0/0 | — | — | — |
| xss_scanner | attr_xss_server | 1 | — | — | **1 confirmed** | — | — |
| command_injection_scanner | vulnerable_server | 5 | 8/8 | 0 | — | No (5/5 identical) | **Yes — see below** |
| command_injection_scanner | hardened_server | 1 | — | 0/0 | — | — | — |

## True positives (evidence-backed)

**SQLi**, probe `'` against `id=`: server returned HTTP 500 with body
`Database error: unrecognized token: "'1''"` on both the first and
repeated request (identical SHA-256), absent from both control
responses (`vscan-control-18473`, `42`, both 200). Correctly flagged
medium severity, "unconfirmed," manual verification recommended —
appropriately hedged language for an error-based indicator that could
still theoretically be a coincidental app-level error unrelated to
the injected quote (it isn't, here, but the module doesn't overclaim).

**XSS**, payload `<script>window.__vscan_xss_marker="<nonce>"</script>`
against `q=`: reflected verbatim into the page body, parsed by the
module's `html.parser`-based check as a real inline `<script>` element
containing the expected marker, reproduced with a second unique nonce.
Correctly labeled "unconfirmed... browser confirmation required."

**Command injection**, all 8 candidate parameters (`cmd`, `command`,
`exec`, `ping`, `host`, `ip`, `domain`, `target`), `semicolon`
separator (`vscan; echo <token>`): token appeared alone in the
response, the literal payload/cmd string did not appear verbatim in
either response (confirmed by direct inspection — the fixture's shell
consumed the `echo` invocation, leaving only the token in stdout),
reproduced with an independent second token. Correctly labeled
**confirmed** (not "unconfirmed" — appropriately, since this technique
genuinely does rule out simple reflection).

## False positives

**Zero**, across all three modules, against the hardened baseline —
5 determinism runs each on the vulnerable target and 1 run each on
hardened produced no incorrect findings in either direction.

## Confirmed false negatives (both with direct evidence, not inferred)

**1. SQLi: boolean/content-based injection without an error string is invisible.**
`id=1' OR '1'='1'` against the vulnerable fixture returns
`Results: [('1', 'widget'), ('2', 'gadget')]` — genuinely 2 rows, vs.
1 row for a normal id lookup (`Results: [('1', 'widget')]`) — real
data exposure via a classic boolean-based injection. No error
signature is produced, so `sqli_scanner.py`'s gate
(`if not probe_only_signatures or not _meaningfully_differs(...): continue`,
line 105) skips it regardless of the fact that
`_meaningfully_differs` would independently return `True` for this
exact response pair. **The module currently requires both an error
signature AND a content difference — it should also accept a strong
content-only difference (e.g. row-count/structural change) as an
indicator on its own**, at appropriately lower confidence, rather than
silently discarding it. This is a real, reproducible coverage gap for
anything but error-based SQLi.

**2. XSS: attribute-context breakout is invisible.**
Built `attr_xss_server.py`, reflecting `q` into
`value="{q}"` unescaped. Manually confirmed the vulnerability is real:
`q="><script>alert(1)</script>` produces
`<input ... value=""><script>alert(1)</script>">`, which any HTML
parser (including Python's own `html.parser`, verified directly) parses
as a genuine standalone `<script>` element — a real, exploitable
reflected XSS. The scanner's own fixed payload
(`<script>...</script>`, no quote/bracket breakout) lands inertly
inside the attribute's quoted value and is never parsed as a real
element — confirmed 0 findings
(`"executable_context": false, "reproduced": false`) against a target
with a genuine, independently-verified XSS. **The module only ever
tries one payload shape suited to body-context reflection; it has no
coverage for attribute-context, event-handler, or `javascript:`-URI
contexts**, all common real-world reflected-XSS shapes.

## Silent-failure / misreporting bug (both modules affected)

Built `selective_timeout_server.py`: answers baseline/control values
in milliseconds, stalls past the 10s client timeout on every actual
probe value. Ran `sqli_scanner` against it:

```
"probes_tested": 4,
"verified_indicators": [],
"verification_status": "not_detected"
```

**Zero of the 4 probes ever received a response** — every one hit
`safe_get`'s `except (httpx.TimeoutException, ...) return None`, and
the code does `if first is None: continue` (line 102) silently, with
no tracking of how many probes actually completed vs. were skipped.
`"probes_tested": 4` is misleading: it's a hardcoded
`len(_PROBES)` (line 165, `"probes_tested": len(_PROBES)`), not a count
of probes that got a real response. **The final report is
indistinguishable from a genuinely clean target that was fully
tested.** This matters most exactly where it's most dangerous: a WAF
or rate-limiter that specifically stalls/blocks on injection-looking
payloads (a very realistic real-world scenario) would cause this
module to report "no indicators" with the same confidence as an
actually-clean target.

`command_injection_scanner` has the analogous defect by construction:
`marker_probes += 1` / `time_probes += 1` (lines 168, 182, 218, 227)
happen unconditionally before the `safe_get` call, not conditioned on
`first is not None`, so `marker_probes_sent`/`time_probes_sent` count
attempts, not successful responses either. I was not able to get a
clean isolated timeout-based reproduction of this for
command_injection_scanner in this session (my second fixture process
died mid-session for environment reasons unrelated to the scanner
code — flagged for re-verification, not claimed as independently
confirmed) but did observe the same counter behavior (56/32 probes
"sent" reported with zero findings) when the target was simply
unreachable, which exercises the identical code path
(`first is None: continue`) via a different failure mode. Recommend
Claude #8's shared harness include a dedicated selective-stall fixture
so this can be re-verified cleanly.

**Recommendation for whoever picks this up:** both modules should
track and report `probes_attempted` vs. `probes_answered` (or
equivalent) in `raw_data`, and downgrade `verification_status` to
something like `"inconclusive_target_unresponsive"` rather than
`"not_detected"` when a meaningful fraction of probes got no response
at all. This is a correctness issue independent of anything else in
this handoff — right now "no vulnerability found" and "couldn't
actually test" are reported identically.

## What I did NOT do

- Did not test SSTI/XXE/deserialization (Claude #2's scope) or the
  other module families.
- Did not wire the `--auth-config`/`--rate-limit` fixes (Claude #7's
  file ownership).
- Did not build the canonical shared Docker/fixture harness (Claude
  #8's task) — the fixtures above are a working stand-in, not a
  replacement for that deliverable.
- Did not test path-based command injection via `_discovered_paths`
  (i.e. injection into paths discovered by directory_scanner/
  sensitive_file_scanner) — only the root-path parameter checks.
- Did not re-attempt the flaky selective-timeout test for
  command_injection_scanner after the fixture process died; flagged
  above rather than papering over it.

## Cross-cutting issue for the gatekeeper (outside my file ownership)

`pip install -e ".[cli]"` fails at the repo root:

```
error: Multiple top-level packages discovered in a flat-layout:
['app', 'docker', 'database', 'configuration']
```

This is a real packaging bug (setuptools auto-discovery picking up
non-package top-level directories) — it means the project's own
documented install command doesn't work out of the box today. This is
Claude #9's file (`pyproject.toml`) but affects every other Claude's
Step 0 tier check, so flagging it prominently: everyone should expect
this failure and fall back to installing the three pinned dependencies
directly (`pip install httpx==0.27.2 dnspython==2.6.1 pydantic==2.9.2
pydantic-settings typer rich --break-system-packages`) rather than
concluding they're Tier 2 when they're actually Tier 1 with a broken
`pyproject.toml`.
