# HANDOFF_cliC_integration.md — CLI report fidelity, Round 3 gatekeeper

## Summary

Integrated all 3 Round 3 submissions (raw_data exposure across 6
formatters, security-header summary/metadata fix, TLS
severity/metadata fix) into the codebase, plus a 4th, out-of-round
integration explicitly requested alongside this gatekeeper pass:
`target_validation_FIXED.py`'s SSRF-allowlist feature
(`VULNSCAN_ALLOWED_TEST_RANGES`) merged into
`app/engine/security/target_validation.py`.

**Process note, disclosed for the record:** Prompt 2's handoff
(`HANDOFF_cliC_header_scanner_fidelity.md`) was missing from the first
upload for this round. Per this round's own instruction ("if a file is
missing or there is a problem, stop there"), integration was paused
and the missing file was requested rather than proceeding without it
or reconstructing its content. It was supplied in a follow-up upload,
verified identical in its accompanying `.py` file to the one received
earlier, and integration proceeded from there. No workaround or
placeholder was used for the gap.

No ownership conflicts this round — all 3 prompts owned disjoint files
(6 formatters / `security_header_scanner.py` /
`tls_scanner.py`), so every diff below was applied directly with no
diff-reconciliation needed, unlike Round 2.

## 1. Prompt 1 — raw_data exposure (6 formatters)

Applied directly, no conflicts:

| File | What changed |
|---|---|
| `json_formatter.py` | `SCHEMA_VERSION` 2→3, each module dict gains an untruncated `"raw_data"` key. Version-history comment documents the bump and explicitly explains why JSON alone stays untruncated (it's the machine-consumption format; every other formatter truncates). |
| `sarif_formatter.py` | `run.properties.module_raw_data` (keyed by module_name), using the same `properties` extension point Round 2's fingerprint diff already established as precedent. Truncated at 20 list items per nested list, with an explicit "N more item(s) omitted" marker — not silent truncation. |
| `html_formatter.py` | Per-module expandable block, consistent with the file's existing finding-card styling. Truncated. |
| `markdown_formatter.py` | New `## Module Details` section, one fenced JSON code block per module with real `raw_data`, truncated at 15 list items, readable in a plain `cat` (not a single unreadable line). |
| `junit_formatter.py` | Per-`<testsuite>` `<properties>`/`<system-out>`-style extension, truncated, well-formed-XML preserved. |
| `csv_formatter.py` | **Deliberately excludes raw_data** — documented in-file: raw_data is per-module (not per-finding) and heterogeneous in shape across modules (port_scanner's `tcp_results` vs. header_scanner's captured headers have nothing in common structurally), so flattening it into CSV's one-row-per-finding shape would either explode the file with unrelated rows or require a second, differently-shaped table that breaks a naive `csv.reader` consumer. This is the documented, reasoned choice the prompt explicitly permitted ("Either is acceptable; a silent omission is not") — not an oversight. |

**Verified independently** (not just trusting Prompt 1's own EXECUTED
claims): built a synthetic `ModuleResult` with `raw_data` containing a
25-entry `tcp_results` list (to exercise truncation) and rendered it
through all 6 registered formatters. Confirmed:
- `raw_data`/its content is present in json/sarif/html/markdown/junit
  output, absent from csv output — matching the documented per-format
  decisions exactly.
- JSON's `raw_data` round-trips through `json.loads()` **exactly**
  equal to the original dict (untruncated, as specified).
- JUnit output remains well-formed XML (`ET.fromstring()` succeeds)
  with the new content present.

`SCHEMA_VERSION == 3` confirmed directly in the integrated file
(gatekeeper step 5), with its version-history comment present and
explaining the bump.

## 2. Prompt 2 — security-header summary/count fix + metadata backfill

Applied directly to `app/engine/scanners/security_header_scanner.py`,
no conflicts. `affected_url` is not populated or touched anywhere in
this file (confirmed via diff review, not just the handoff's own
grep-based claim) — **no fingerprint impact from this submission.**

**The count-divergence bug — reproduced independently, confirmed
fixed** (gatekeeper step 7, not just trusting Prompt 2's own test
output): built the exact motivating scenario from scratch (1 missing
header + 1 cookie issue + 1 CORS issue firing together) two ways:

1. Directly against the new `_summarize_findings()` pure function with
   3 synthetic `FindingCandidate` objects:
   ```
   len(findings) = 3
   summary       = '3 finding(s): 1 security-header best-practice observation(s), 1 cookie-flag issue(s), 1 CORS issue(s).'
   ```
2. End-to-end against the real, unmodified `SecurityHeaderScanner.run()`
   (stubbing only the I/O boundary — `make_client`/`determine_base_url`/
   `safe_get`/`revalidate_before_connect` — with synthetic HTTP
   responses containing a present-but-insecure cookie, 5 missing
   optional headers, and a CORS-reflecting probe response):
   ```
   run() result summary: '7 finding(s): 5 security-header best-practice observation(s), 1 cookie-flag issue(s), 1 CORS issue(s).'
   ```
   Confirmed `result.summary`'s stated count equals `len(result.findings)`
   exactly, and — via a real loop over every constructed finding, not
   spot-checked — that every finding has non-`None`
   `finding_type`/`confidence`/`verification_status`/`detection_method`.

Both checks pass. The original bug (`summary` derived from `missing`,
a list only the missing-header loop appended to, silently diverging
from `len(findings)` the moment any other check type fired) is
confirmed fixed by direct re-execution against the real code, not by
reading the diff and trusting it.

**Metadata backfill**: `finding_type`/`confidence`/`verification_status`/
`detection_method` populated at all 6 finding-construction sites, with
an explicit, sound confidence-in-absence vs. confidence-in-risk
distinction documented in the handoff (all `confidence="high"` values
rate the directness of the *observation* — "this exact response either
did or didn't contain this header" — never the separate, still-hedged
claim of real-world exploitability, which remains in each finding's
unchanged `description` text). This is the correct distinction the
prompt required and is not a regression toward false confidence.

## 3. Prompt 3 — TLS severity differentiation + metadata backfill

Applied directly to `app/engine/scanners/tls_scanner.py`, no
conflicts. `affected_url` untouched (confirmed via diff review) — no
fingerprint impact. No new `ScanContext` field added (correctly
respected the "shared-file territory outside this prompt's ownership"
boundary) — target-type-aware severity was considered and explicitly,
reasonably declined for this pass.

**Severity mapping — reproduced independently across all 6 categories**
(gatekeeper step 8, driven directly against the real
`_certificate_failure()` + `_CERT_FAILURE_SEVERITY` dict, using
synthetic `ssl.SSLCertVerificationError`-like objects with real
OpenSSL `verify_code` values matching `_CODE_MATCHED_VERIFY_CODES`,
not reasoned through):

| Category | Severity (verified) |
|---|---|
| `tls_certificate_expired` | high |
| `tls_certificate_hostname_mismatch` | high |
| `tls_certificate_self_signed` | medium |
| `tls_certificate_untrusted_chain` | medium |
| `tls_certificate_not_yet_valid` | medium |
| `tls_certificate_verification_failed` (fallback) | medium |

Confirmed: **not** uniformly "high" (`{"high", "medium"}`, 2 distinct
values across the 6 categories) — the specific bug this round exists
to fix is genuinely fixed. Regression-checked (also independently, via
source inspection of the actual finding-construction blocks, not
trusted from the handoff) that `weak_tls_protocol`/
`weak_tls_cipher_suite` findings still carry `severity="high"`
unchanged — these remain the stronger, directly-confirmed-via-completed-
handshake category of evidence, correctly left untouched.

**Cert-metadata-on-failure investigation** (Prompt 3 §3): evaluated on
its own merits per the gatekeeper prompt's step 3. **Not applied this
pass** — correctly scoped out by the implementer. The proposed
approach requires a second, unverified TLS connection purely to fetch
display metadata after the first (verified) attempt already failed,
which (a) is a real extra network round-trip per TLS failure that
should be gated by `context.rate_limiter` if set, meaning it touches
`run()`'s control flow beyond a simple helper addition, and (b)
changes `TLSHandshakeResult.cert`'s meaning to "populated on success
AND one specific failure path, by two different code paths," which
needs its own documentation treatment. This is a reasonable, sound
call to defer rather than force a fix — flagged here as a genuine
future-work item, not a gap in this round's completeness.

## 4. `target_validation_FIXED.py` integration (out-of-round, requested
## alongside this gatekeeper pass)

Diffed `target_validation_FIXED.py` against the base project's
`app/engine/security/target_validation.py` before applying anything.
The delta was exactly one additive feature — the
`VULNSCAN_ALLOWED_TEST_RANGES` opt-in allowlist
(`_load_allowed_test_ranges`/`_is_explicitly_allowed`, gating
`_is_blocked_ip`) — with no other changes to the file's existing
async/`asyncio.to_thread` structure, which the base project already
had. Applied wholesale (the two files were otherwise identical).

Confirmed post-integration:
- `validate_target_submission`/`revalidate_before_connect` signatures
  unchanged (`async def ... -> ValidatedTarget`), so none of the 20+
  existing call sites (12 scanner modules + `app/services/scheduler/
  loop.py`) needed any change — verified by grep, every call site
  already uses `await` correctly against the unchanged signature.
- The allowlist is opt-in via environment variable only, fails closed
  on a malformed CIDR entry (skips that entry, doesn't crash or
  silently allow everything), and does not weaken the cloud-metadata
  literal-host block — all as documented in the file's own extensive
  comments, verified by reading the actual gating logic
  (`_is_blocked_ip` checks `_is_explicitly_allowed` first but still
  requires an explicit network match, and `_BLOCKED_LITERAL_HOSTS` is
  checked earlier in `_validate_core_sync`, unconditionally, before
  the allowlist is ever consulted).

## 5. Fingerprint impact assessment (gatekeeper step 4)

Checked directly against each submission's actual diff, not just
handoff claims: **no finding's `affected_url` population changed in
any of the 3 submissions.** Confirmed via `diff` + targeted grep on
both Prompt 2's and Prompt 3's changes — zero `affected_url` lines in
either diff. `fingerprint_for`'s inputs are therefore unaffected by
this round; existing suppression-file entries written against
pre-Round-3 fingerprints remain valid.

The one thing that **does** change per-finding output, without
affecting fingerprints, is the newly-populated
`finding_type`/`confidence`/`verification_status`/`detection_method`
fields on every `security_header_scanner.py`/`tls_scanner.py` finding
— none of these 4 fields are among `fingerprint_for`'s 5 hashed inputs
(`module_name`, `category`, `title`, `affected_url`,
`parameter_name`), so this is a genuine no-impact confirmation, not an
assumption.

## 6. Verification output

```
$ python3 -m compileall -q app tests
(exit 0)
```

Steps 7 and 8 (bug reproduction, TLS severity re-verification) are
detailed above with real output, run independently against the actual
integrated code — not reproduced from the implementers' own claimed
output.

Additional integrated smoke test across all 6 registered formatters
with a synthetic `ModuleResult` containing real `raw_data`:
```
json      : raw_data/tcp_results present = True
sarif     : raw_data/tcp_results present = True
html      : raw_data/tcp_results present = True
csv       : raw_data/tcp_results present = False   (by design)
markdown  : raw_data/tcp_results present = True
junit     : raw_data/tcp_results present = True
PASS: JSON raw_data round-trips exactly (untruncated)
PASS: JUnit output still well-formed XML with raw_data content added
```

Engine-purity grep (`app.db`/`app.api`/SQLAlchemy/FastAPI) across
every file touched this round (6 formatters,
`security_header_scanner.py`, `tls_scanner.py`,
`target_validation.py`) — zero real matches (only the existing
in-comment references to the rule itself).

## Status block

- **IMPLEMENTED**: applied all 3 Round 3 submissions' file changes
  directly (no conflicts to resolve), plus `target_validation.py`'s
  allowlist integration.
- **EXECUTED**: full-tree `compileall`; independent bug reproduction
  for the security-header count-divergence fix (both pure-function and
  real `run()`-level); independent TLS severity-mapping verification
  across all 6 categories plus a weak-protocol/cipher regression
  check; a full 6-formatter raw_data smoke test including JSON
  round-trip and JUnit well-formedness; `target_validation.py` call-site
  grep confirming zero breakage.
- **STATICALLY REVIEWED**: Prompt 3's proposed (not applied)
  cert-metadata-on-failure diff — evaluated and correctly left as
  future work, not implemented this pass.
- **NOT VERIFIED**: none of this round's changes required
  `typer`/`httpx`/live-network execution beyond what was already
  stubbed for the independent re-verification above; no gaps to
  report here beyond the standing, already-disclosed project-wide
  limitation (no real network/Docker/Postgres execution environment
  available in this sandbox, unchanged from every prior round).
- **FILES MODIFIED**: `app/cli/formatters/json_formatter.py`,
  `sarif_formatter.py`, `html_formatter.py`, `csv_formatter.py`,
  `markdown_formatter.py`, `junit_formatter.py`,
  `app/engine/scanners/security_header_scanner.py`,
  `app/engine/scanners/tls_scanner.py`,
  `app/engine/security/target_validation.py`.
- **FILES CREATED**: none beyond this handoff (the implementers' own
  manual test scripts were reviewed but not copied into the tree as
  part of this integration — none of the 3 prompts requested pytest
  suite wiring, consistent with this round's narrower scope).
- **KNOWN LIMITATIONS**:
  1. CSV formatter genuinely, deliberately does not expose `raw_data`
     — by design (see §1), not a gap needing a follow-up fix.
  2. SARIF/HTML/Markdown/JUnit all truncate `raw_data`'s nested lists
     (20/–/15/– items respectively — see each formatter's own
     `_MAX_LIST_ITEMS`); only JSON is untruncated. A user who needs
     the full untruncated payload from a truncating format must use
     `--format json`.
  3. Truncation logic is duplicated across the 4 truncating formatters
     rather than factored into one shared helper — flagged by Prompt
     1's own handoff as a gap for whoever next touches formatter code,
     not fixed in this integration pass (would require introducing a
     new shared util file, outside every submission's file-ownership
     scope this round).
  4. Prompt 3's cert-metadata-on-failure idea remains unimplemented,
     with a sketched (not ready-to-apply) diff in its own handoff —
     genuine future work, not silently dropped.
  5. TLS's target-type-aware severity option (treating self-signed/
     untrusted-chain even more leniently on private/RFC1918 targets)
     was considered and explicitly deferred — the static medium
     default already closes this round's motivating bug; the
     conditional refinement is a reasonable follow-up, not required
     here.
