# HANDOFF_cliD_backup_exposure.md — Round 4, Prompt 3

## FILES CREATED
- `app/engine/scanners/backup_exposure_scanner.py` (new module, `name = "backup_exposure_scanner"`)
- `test_backup_exposure_scanner_manual.py` (compact synthetic test script, repo root, not wired into `tests/`)

## REGISTRY.PY DIFF (proposed, not applied — Codex applies)
Import, alongside the other scanner imports:
```python
from app.engine.scanners.backup_exposure_scanner import BackupExposureScanner
```
Registry entry:
```python
"backup_exposure_scanner": BackupExposureScanner(),
```
Append to `MODULE_EXECUTION_ORDER` (after `api_security_scanner`, following the
Round-3 convention of appending new modules at the end since no other module
depends on this one's output and nothing depends on it):
```python
"backup_exposure_scanner",
```

## BASE-FILENAME / EXTENSION LISTS AND WHY

**VCS paths checked** (one high-signal entry point per system, not every file
under each VCS directory — matches sensitive_file_scanner.py's precedent of
picking the most structurally distinctive file rather than exhaustively
enumerating):
- `.git/config`, `.git/HEAD` — the two most reliable Git metadata files;
  content-validated against the same regexes sensitive_file_scanner.py
  already trusts (`[core]`/`repositoryformatversion` for config; `ref:
  refs/`/40-hex-SHA for HEAD).
- `.svn/entries` — Subversion's per-directory metadata file.
- `.hg/hgrc` — Mercurial's config file.

**Sensitive base filenames** (`_SENSITIVE_BASENAMES`): chosen because each one's
*live* version is a file that legitimately contains credentials/secrets, so a
stray backup copy is meaningfully worse than a backup of arbitrary source —
`config.php`, `wp-config.php`, `.env`, `web.config`, `settings.py`,
`database.php`, `configuration.php`, `config.inc.php`, `appsettings.json`,
`.htpasswd`, `config.yml`, `config.yaml`, `secrets.yml`. These span the
PHP/.NET/Python/Node/YAML config surfaces most commonly seen in the wild
without trying to be exhaustive.

**Backup/temp suffixes** (`_BACKUP_SUFFIXES`): `.bak`, `.old`, `.orig`, `.save`,
`~`, `.swp`, `.copy`, `.tmp` — the standard set of markers left behind by
editors (`~`, `.swp`), manual "just in case" copies (`.bak`, `.old`, `.orig`,
`.save`, `.copy`), and deploy-script temp artifacts (`.tmp`).

These are combined combinatorially (13 × 8 = 104 backup-path checks) plus the
4 VCS paths = 108 total probes per scan, purely additive to this new module —
same low-concurrency/delay-throttled pattern as sensitive_file_scanner.py
(`DIRECTORY_SCANNER_CONCURRENCY`/`DIRECTORY_SCANNER_DELAY_SECONDS`), so no new
DoS-relevant behavior is introduced.

## SEVERITY LOGIC
- VCS exposure (any of the 4 paths, content-validated + reproduced): **HIGH**,
  unconditionally — matches Prompt 3's brief and sensitive_file_scanner.py's
  existing treatment of `.git/config`/`.git/HEAD`.
- Backup file exposure: **MEDIUM** baseline when content is config/source-shaped
  but no credential-looking pattern is found; escalated to **HIGH** when the
  response body also matches one of `_SECRET_PATTERNS` (DB password
  assignment, API/secret/access key assignment, AWS access-key-ID shape,
  PEM private-key header, or a DSN with embedded credentials). The escalation
  is stated honestly in the finding description as "appears to contain
  sensitive material; does not confirm the credential is still valid" —
  matches this codebase's hedged-tone standard.

## METADATA STANDARD
Every `FindingCandidate` populates `finding_type="confirmed_exposure"`,
`confidence` (`"high"` for VCS and secret-pattern-matched backups, `"medium"`
for backup files validated as config-shaped but with no secret pattern),
`verification_status="confirmed"` (both classes require a 200 + soft-404
rejection + content signature match + reproduction on a second request before
becoming a finding at all — nothing here is speculative), and
`detection_method="content_signature_match_reproduced"`. `affected_url` is
the full probe URL, consistent with sensitive_file_scanner.py's convention.

## TEST OUTPUT
```
[PASS] git HEAD with real ref content -> validated as Git HEAD reference
[PASS] .git/config returning an HTML fallback page -> NOT validated
[PASS] backup file with config markers -> validated as config/source-like
[PASS] DB_PASSWORD assignment -> secret pattern matched (severity should upgrade to high)
[PASS] generic key=value backup content -> still validated (config-shaped)
[PASS] generic backup content -> no secret pattern matched (stays medium)
[PASS] backup path returning ordinary HTML page -> rejected outright
[PASS] AKIA-prefixed key -> secret pattern matched

All assertions passed.
```
This exercises the pure `validate_vcs_content` / `validate_backup_content` /
`_matched_secret_pattern` functions directly (no network, no httpx client),
which is where all the actual detection logic lives — the async `run()`
orchestration around them (soft-404 baseline collection, semaphore-bounded
`asyncio.gather`, reproduce-before-confirm) is a structural match to
sensitive_file_scanner.py's already-reviewed pattern, copied deliberately
rather than reinvented.

## IMPLEMENTED / STATICALLY REVIEWED / EXECUTED / NOT VERIFIED
- IMPLEMENTED: full module logic, both VCS and backup-file checks, secret-
  pattern escalation, soft-404 baseline suppression, reproduction-before-
  confirm gate, raw_data population, registry diff.
- STATICALLY REVIEWED: `run()`'s async orchestration (client lifecycle,
  `safe_get`/`determine_base_url`/`make_client` usage, `context.report_detail`
  calls) — matches `sensitive_file_scanner.py`'s pattern line-for-line in
  structure; not exercised end-to-end because `httpx` is not installed in
  this sandbox (no network access to install it).
- EXECUTED: `python3 -m py_compile` (clean) and the 8-assertion synthetic
  test above, against the real module with `httpx`/`pydantic`/
  `target_validation` stubbed only at the import boundary (see
  KNOWN LIMITATIONS) — the functions under test are the real, unmodified
  code, not a copy.
- NOT VERIFIED: the full `run()` coroutine end-to-end against a real or
  mocked `httpx.AsyncClient` (blocked by `httpx` not being installed in this
  sandbox — one install attempt was made and failed with no network access,
  per the EFFICIENCY RULES cap of one reasonable attempt before moving on).

## GATEKEEPER NEEDS
None — this module has no dependency on Prompt 5's `credentials.py` or any
other in-flight file from this round; it only touches its own new file.

## KNOWN LIMITATIONS / OBSERVATIONS
- `pydantic` and `httpx` are both absent from this sandbox, so the test
  script stubs both (plus `app.engine.security.target_validation`) at the
  `sys.modules` level purely to make the module importable — it does not fake
  any of `backup_exposure_scanner.py`'s own logic. The real `run()` path
  (client open/close, actual GET calls, `asyncio.gather` scheduling) is
  therefore statically reviewed against `sensitive_file_scanner.py`'s
  precedent but not executed in this sandbox.
- The secret-pattern regexes are intentionally narrow (DB password, API/
  secret/access key, AWS key ID shape, PEM private-key header, DSN with
  embedded credentials) to keep the HIGH-escalation path low-false-positive;
  a backup file containing a secret in some other shape (e.g. a bare JWT, a
  Slack webhook URL) would still be flagged MEDIUM, not HIGH. Noting this as
  a reasonable place to extend the pattern list in a future round rather than
  trying to enumerate every secret shape now.
- `_BACKUP_FILE_PATHS`'s combinatorial construction (13 basenames × 8
  suffixes) is a general-purpose pattern that a later round could factor into
  a shared `wordlists.py`-style helper if more modules end up wanting
  basename × suffix combinatorics — not done here since I own only this one
  file this round (per OWNERSHIP RULE), flagging it for the gatekeeper's
  awareness only.
