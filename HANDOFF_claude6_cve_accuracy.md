# Handoff: Claude #6 — API/Email scanner + CVE correlation accuracy

## Scope
- `app/engine/scanners/api_security_scanner.py`
- `app/engine/scanners/email_security_scanner.py`
- `app/services/cve_intelligence/correlator.py`
- `app/services/cve_intelligence/version_matching.py`
- `app/services/cve_intelligence/cpe_mappings.json`

## Tier status: TIER 1
Network egress and pip worked. Installed the real dependency set
(`httpx`, `dnspython`, `pydantic`/`pydantic-settings`, `fastapi`,
`sqlalchemy`, `asyncpg`, `argon2-cffi`, `pyjwt`, `croniter`,
`prometheus-client`, etc.) and stood up a real local PostgreSQL 16
instance (`vulnscanner_test` DB) to run the actual pytest suite rather
than reading source only.

**Cross-cutting packaging issues found (outside my scope, flagging for
whoever owns build/packaging, likely Claude #9):**
- `pip install -e .[cli]` fails outright — flat-layout setuptools
  auto-discovery picks up `app`, `docker`, `database`, `configuration`
  as top-level packages and errors. Worked around with
  `PYTHONPATH=.` instead of an editable install.
- `pydantic-settings` is imported at runtime (`app/config/settings.py`)
  but isn't declared in `pyproject.toml`/`requirements.txt`.
- `postgresql` service needs to be started manually
  (`service postgresql start`) in this sandbox each session — it does
  not persist as a running process across tool-call boundaries, though
  the database and its data do persist on disk.

## Fixed (1 confirmed bug, in-scope file)

### `version_matching.py` — `InvalidVersion` crash on suffixed range bounds → discards ALL scan CVE results, not just the offending one

**Root cause:** `check_version_against_range()` validated each range
bound with `try_parse_version()` (which strips a documented allowlist
of vendor suffixes, e.g. OpenSSH's `"9.2p1"` → `Version("9.2")`), but
then re-parsed the *same raw strings* with the bare `Version()`
constructor for the actual comparison. `Version("9.2p1")` raises
`InvalidVersion` — exactly on the strings the validation step had just
accepted as parseable.

**Reproduced live** (before fix):
```python
check_version_against_range("9.5p1", VersionRange(start_including="9.2p1", end_excluding="9.8p1"))
# -> InvalidVersion: Invalid version: '9.2p1'
```

**Why this matters at scale, not just for one entry:** I traced the
call chain — `nvd_client.py` populates `VersionRange` bounds verbatim
from the live NVD API's `versionStartIncluding`/`versionEndExcluding`/
etc. fields (confirmed in `nvd_client.py` lines ~337-348), so
suffixed bounds are field-plausible, not synthetic. The uncaught
exception propagates out of `correlator.py` into a broad
`except Exception` in `orchestrator.py` around the whole CVE
correlation step. That handler logs the error, rolls back, and marks
the scan `COMPLETED_WITH_ERRORS` — but it discards CVE correlation
results for **every technology detected in the scan**, not just the
one with the malformed bound. One bad NVD entry for, say, OpenSSH
silently takes down CVE reporting for Apache, WordPress, etc. in the
same scan.

**Fix:** parse each bound exactly once via `try_parse_version()` and
reuse the parsed `Version` object for all four comparisons, instead of
re-parsing raw strings with the bare constructor. See
`version_matching.py` diff (function `check_version_against_range`).

**Regression tests added** (`tests/unit/test_version_matching.py`):
- `test_suffixed_bound_does_not_raise_and_compares_correctly` — exact
  repro case plus boundary checks (in-range, below start,
  end-exclusive boundary is excluded).
- `test_suffixed_end_including_bound_is_inclusive` — MySQL-style
  `"8.0.34-log"` suffix, checks the including-boundary is inclusive.

**Verification:** ran the fix 5x directly (deterministic), then ran
the full owned-scope suite (`test_version_matching.py`,
`test_correlator.py`, `test_api_security_scanner.py`,
`test_email_security_scanner.py`) — 38/38 pass, no regressions.

## Flagged, NOT changed (evidence unavailable in this sandbox)

### `cpe_mappings.json` — suspected wrong CPE vendor for `nginx`

Current mapping: `nginx` → vendor `"f5"`. Based on training-data
recollection I believe NVD's actual CPE dictionary vendor for the
nginx web server is `"nginx"` (i.e. `cpe:2.3:a:nginx:nginx:...`), kept
stable under that name even after F5's 2019 acquisition of NGINX Inc.,
since CPE identifiers are meant to stay stable once assigned to
existing CVE records.

**I could not verify this live.** `nvd.nist.gov`, `services.nvd.nist.gov`,
and `cve.circl.lu` are all outside this sandbox's network allowlist —
confirmed via `curl` (`x-deny-reason: host_not_allowed` / 403).
Per the "no fabricated confidence" rule I'm not silently changing a
data file on recollection alone; flagging it loudly instead.

**Why this matters if I'm right:** wrong vendor means Path A (direct
CPE match against NVD, HIGH confidence) returns zero results for
*every* nginx scan — one of the most common targets — silently
falling through to Path B (keyword search, LOW confidence only). Not
a crash, not a missing finding, just quietly worse evidence quality
for a very common piece of software. Recommend whoever has NVD/CIRCL
access next verifies `cpe:2.3:a:nginx:nginx` vs `cpe:2.3:a:f5:nginx`
and corrects if I'm right.

## Adversarial testing performed, no bug found (documented for record)

- **`api_security_scanner.py` soft-404 suppression, path-echo case:**
  tested a 404 handler that echoes the requested path back in the body
  (`"Sorry, /swagger.json could not be found..."`), across all 10
  `API_DOC_PATHS` entries with distinct path lengths. Correctly
  suppressed as soft-404 in all cases — the 0.90 length/similarity
  thresholds tolerate the small path-substring difference relative to
  a realistic 404 page's total length.
- **`api_security_scanner.py` soft-404 suppression, false-suppression
  risk:** tested whether a genuinely small/minimal real `openapi.json`
  could be falsely swallowed as a soft-404 against a same-content-type,
  similarly-short JSON 404 envelope (API-gateway style). Correctly
  still detected and reported — the structural OpenAPI validation
  (`openapi`/`swagger` version key + `paths` dict) provides an
  independent signal from the soft-404 text-similarity check.
- **`email_security_scanner.py` multi-chunk TXT reassembly:** the
  existing test fixtures only ever construct single-chunk TXT records
  (`.strings = [value.encode()]`), which is a coverage gap — DNS
  splits any TXT string over 255 bytes into multiple chunks, and long
  SPF records (many `include:` entries) commonly exceed that in the
  wild. Verified `_resolve_txt()` correctly joins all chunks
  (`"".join(... for part in record.strings)`) so the terminating
  qualifier isn't lost even when it lands in a later chunk. Added
  `test_spf_record_split_across_multiple_txt_chunks_is_reassembled` to
  close the coverage gap and guard against regression.
- **`email_security_scanner.py` case sensitivity:** `_tag_value()`
  lowercases both the tag key and value on comparison, so `p=REJECT`
  parses identically to `p=reject`. No bug.
- **`email_security_scanner.py` DNS lookup-error handling:** already
  covered by an existing test
  (`test_dns_timeout_does_not_become_missing_policy`) — confirmed the
  scanner correctly distinguishes "lookup failed" from "no record
  found," avoiding a false-positive "missing SPF" report when the
  check itself couldn't run. No changes needed.

## Files changed
- `app/services/cve_intelligence/version_matching.py` — bug fix
  (`check_version_against_range`).
- `tests/unit/test_version_matching.py` — 2 new regression tests.
- `tests/unit/test_email_security_scanner.py` — 1 new regression test
  (`_ChunkedTXT` fixture + multi-chunk reassembly test).

## Test evidence
```
38 passed in 2.23s
```
(35 pre-existing + 3 new; ran the new tests individually 5x/3x for
determinism as well — all pass identically each time.)
