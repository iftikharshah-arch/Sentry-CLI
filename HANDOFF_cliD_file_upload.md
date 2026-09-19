# HANDOFF — Prompt 6: file_upload_scanner (Round 4)

## FILES CREATED
- `app/engine/scanners/file_upload_scanner.py` (new module, name: `"file_upload_scanner"`)

No other files touched, per this round's OWNERSHIP RULE.

## REGISTRY.PY DIFF (proposed, not applied — Codex applies at integration)

Import block (alphabetical, matching existing style):
```python
from app.engine.scanners.file_upload_scanner import FileUploadScanner
```

`MODULE_EXECUTION_ORDER` — append after `"insecure_deserialization_scanner"` (end of list, consistent with Round 4's other 8 new modules all appending after the existing 23):
```python
    "file_upload_scanner",
```

`REGISTRY` — append:
```python
    "file_upload_scanner": FileUploadScanner(),
```

## IMPLEMENTED

- Form discovery: fetches the homepage plus up to `_MAX_EXTRA_PAGES` (5)
  additional pages sourced from `directory_scanner`'s prior results
  (same bounded-discovery pattern as `csrf_scanner.py`'s
  `_extra_paths_from_prior_results` — reimplemented locally in this
  file rather than imported, per module-isolation).
- A local `_UploadFormParser(HTMLParser)` finds any `<form>` containing
  an `<input type="file">`, capturing the form's action URL and the
  file input's `name` (falls back to `"file"` if unnamed).
- One bounded probe per discovered form, capped at `_MAX_FORMS` (5)
  forms total per scan.
- The probe: a multipart POST via a local `_safe_upload_post` helper
  (same timeout/size-cap/throttle discipline as `http_client.safe_get`
  and `xxe_scanner.py`'s `_safe_post`, kept local to this file for the
  same reason xxe's helper is local — avoids touching the shared
  `http_client.py` another parallel session may be editing).
- Response classification is a **pure function**,
  `_classify_upload_response(status_code, response_text,
  response_headers, sent_filename) -> _ClassifiedOutcome`, with no I/O,
  specifically so it's directly unit-testable against synthetic
  inputs. It distinguishes four outcomes: `accepted_url_disclosed`,
  `accepted_no_url`, `sanitized` (filename stem present but renamed —
  logged as a defense observed, not a finding), and `rejected`
  (rejection-indicative status code or body text, or no response at
  all).
- Severity mapping exactly per the prompt: HIGH for
  `accepted_url_disclosed`, MEDIUM for `accepted_no_url`, no finding
  for `sanitized`/`rejected` (both logged in `raw_data.probes[].note`
  as negative evidence, matching `directory_scanner.py`'s evidentiary
  spirit).
- `FindingCandidate` fully populated per the METADATA STANDARD:
  `finding_type="confirmed_behavior"` for the HIGH case (the upload
  acceptance itself IS observed fact) vs. `"potential_weakness"` for
  the MEDIUM case (can't independently gauge exploitability without
  the follow-on request this module deliberately doesn't make);
  `verification_status="observed"` vs `"unverified"` accordingly;
  `confidence="high"`/`"medium"`; `detection_method` names the exact
  probe technique; `affected_url` is the form's action URL (fingerprint
  contract: consistent per-form, same convention as `csrf_scanner.py`).
- Never overclaims code execution in finding text — description text
  explicitly states "does not confirm the uploaded content can be
  executed" for both severities, matching the hedged-tone standard.

## THE EXACT INERT TEST-FILE SCHEME

- **Filename sent**: `test.php` (single fixed dangerous extension, not
  a matrix — this is a breadth check across forms per the EFFICIENCY
  RULES, not an exhaustive bypass-technique fuzzer).
- **Content-Type sent**: `image/jpeg` (deliberately mismatched —
  extension says PHP, MIME type claims image, the classic bypass
  pattern this check is testing whether the server falls for).
- **File content**: always exactly `"vulnscan-file-upload-test-" +
  secrets.token_hex(8)` — plain ASCII hex digits and a fixed literal
  prefix, encoded with `.encode("ascii")`. Constructed in exactly one
  place, `_build_upload_payload()`, so this guarantee is trivially
  auditable: **no PHP/ASP/JSP tags, no shell metacharacters, no markup
  of any kind — this string cannot be interpreted as code by any
  server-side language the extension might imply.**
- The uploaded file's resulting URL, if disclosed, is **never
  visited** — confirmed by code inspection: no request is made using
  `classified.disclosed_url` anywhere in the module; it's only stored
  in `raw_data`/`response_evidence` as text.

## EXECUTED (test output)

Ran a standalone script (see NOT WIRED INTO tests/ below) —
`python3 standalone_test_file_upload_scanner.py`:

```
== _classify_upload_response ==
  ok   accepted + URL disclosed -> outcome
  ok   accepted + URL disclosed -> url captured
  ok   accepted, no URL -> outcome
  ok   accepted, no URL -> no url captured
  ok   rejected -> outcome
  ok   sanitized/renamed -> outcome
  ok   no response -> treated as rejected
== FileUploadScanner().run() ==
  ok   accepted+URL: finding count
  ok   accepted+URL: severity
  ok   accepted, no URL: finding count
  ok   accepted, no URL: severity
  ok   rejected: finding count

TOTAL: 12 passed, 0 failed
```

Covers the three scenarios the prompt asked for (accepted+URL-disclosed
→ HIGH, accepted+no-URL → MEDIUM, rejected → no finding) both as pure
classifier assertions and end-to-end through `FileUploadScanner().run()`
against `httpx.MockTransport`, plus a bonus `sanitized` case and a
connection-failure case. `py_compile` and a real import against this
sandbox's installed `httpx`/`pydantic` both succeeded.

**NOT WIRED INTO `tests/`** — per EFFICIENCY RULES #2, this is a
compact standalone script (not part of the pytest suite), living
outside the repo tree. If Codex/gatekeeper wants it promoted into
`tests/unit/test_file_upload_scanner.py`, the `httpx.MockTransport`
handlers in the script are already shaped like this codebase's
existing scanner tests (see `tests/unit/test_csrf_scanner.py`) and
should port over with minimal changes.

## NOT VERIFIED

- No live network testing against any real target or real upload
  endpoint, per the EFFICIENCY RULES — everything above is synthetic/
  mocked. Real-world multipart body encoding, real server-side
  filename-sanitization behavior, and real WAF/upload-filter responses
  are only as faithful as the synthetic responses constructed here.
- `context.rate_limiter` throttling is wired identically to every
  other module (`throttle(context)` inside the POST helper, same as
  `safe_get`), but not exercised under an actual configured
  `RateLimiter` instance in this test pass — only that the call site
  exists and doesn't crash when `context.rate_limiter` is `None`.

## GATEKEEPER NEEDS

- None. This module has no dependency on `credentials.py` or any other
  shared Round 4 artifact — self-contained.

## KNOWN LIMITATIONS / OBSERVATIONS

- Forms with `<input type="file">` but no `enctype="multipart/form-data"`
  attribute are still probed (many real pages omit the attribute even
  though the browser requires it) — this module doesn't gate on
  `enctype` being present/correct, only on the file input existing.
  If that turns out to produce noise against certain frameworks, it's
  an easy follow-up filter, not attempted here to stay in scope.
- The `_classify_upload_response` "sanitized" detection (filename stem
  present but with a different extension) is a heuristic regex match,
  not a structural parse of whatever response format (HTML/JSON/plain
  text) the server used — noting this rather than fixing it, since a
  more robust content-type-aware parser is beyond this round's scope.
- Noticed `sensitive_file_scanner.py` and `directory_scanner.py` share
  a very similar HTTP-probing shape to what I ended up rebuilding
  locally in `_safe_upload_post`/`_UploadFormParser` — not touching
  those files (not mine to edit this round), just flagging that a
  shared "safe multipart POST" helper alongside the existing
  `safe_get` in `http_client.py` could be worth factoring out for the
  gatekeeper's consideration, the same way `xxe_scanner.py`'s
  `_safe_post` and this module's `_safe_upload_post` are currently
  near-duplicates of each other.
