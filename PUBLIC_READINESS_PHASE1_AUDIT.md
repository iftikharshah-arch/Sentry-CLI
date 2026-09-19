# Public Readiness Phase 1 Audit

Date: 2026-09-15

## S]cope and evidence

This is the pre-implementation audit requested by the supplied assessment. No scanner behavior was changed. The repository root currently reports `backend/` as untracked, so there is no trustworthy committed baseline for a release review. The supplied `round6-test.json` was inspected as a report fixture only; no public target was scanned in this audit.

Focused contract test command executed:

```text
python -m pytest -p no:cacheprovider tests/unit/test_security_header_scanner.py tests/unit/test_email_security_scanner.py tests/unit/test_technology_scanner.py tests/unit/test_cve_correlation_scanner.py tests/unit/test_runner_module_selection.py tests/unit/test_target_validation.py tests/unit/test_risk_engine.py -q
```

Result: 60 passed and 4 failed. The failures are described below. No full suite, benchmark, package-install test, or live scan was run.

## Architecture and data flow

`vulnscan` is the console entry point (`pyproject.toml`, `[project.scripts]`). `app.cli.main.scan` validates a target, constructs `ScanContext`, and calls `app.engine.runner.run_scan`. The runner executes names selected from `MODULE_EXECUTION_ORDER`, stores each `ModuleResult` in `context.prior_results`, and yields results in order (`app/engine/runner.py:121-203`). `prepare_result` deduplicates, redacts, and computes the top-level risk score (`app/cli/result_processing.py:11-45`); formatters serialize the resulting `CLIScanResult`.

The registry contains 35 scanner entries in ordered execution (`app/engine/scanners/registry.py:84-155`). Module selection is genuine skip-before-run, not post-processing: excluded modules are neither executed nor placed in `prior_results` (`app/engine/runner.py:146-188`).

The current finding contract is a permissive dataclass with optional confidence, verification, lifecycle-like fields, evidence, URLs, and root-cause data (`app/engine/scanners/base.py:38-64`). It does not enforce enums, required rule identifiers, affected locations, evidence type, or lifecycle transitions. This is a release-blocker design gap.

## Report fixture trace

Verified fixture facts:

- The fixture is schema version 4 and names one resolved IP, `137.74.187.100`, although its DNS module records five A records.
- It contains 35 module results, four serialized findings, and `overall_risk_score` 1.7.
- `security_header_scanner` serializes two findings but its summary states three.
- `backup_exposure_scanner` is a failure with an empty summary and `Module timed out after 60s.` error message.
- The two header findings and the SPF finding have `affected_url: null`.
- The CSRF finding is correctly labeled `unverified`, but its rendered title/summary include a redaction marker.

## Reproduction matrix for the ten assessment concerns

| Concern | Current code evidence | Fixture status | Audit conclusion and safest correction |
| --- | --- | --- | --- |
| Header count differs from findings | Current `_summarize_findings` deliberately uses `len(findings)` (`security_header_scanner.py:58-80`). | Reproduced from fixture: summary 3, serialized 2. | The fixture does not match the current intended code path. Add an end-to-end serialization regression test that asserts summary count equals final findings after redaction and deduplication. |
| Permissions Policy used as corroboration for X Content Type Options | Current expected-header list treats the headers independently (`security_header_scanner.py:20-26`); the current module does not use a cross-header corroboration field for this check. | Fixture reports only X Content Type Options and framing findings. | Treat as stale/unproven for the current source. Add a fixture that asserts independent rule IDs and no cross-control corroboration. |
| Redaction damages useful evidence | `redact` classifies any key containing `cookie`, `session`, or `csrf` as sensitive (`core/redaction.py:64-83, 126-147`). `safe_get` redacts all response headers before scanners consume them (`http_client.py:189, 217-220`). | Reproduced indirectly: two security-header cookie tests and one PHP-cookie technology test fail because Set-Cookie is redacted before parsing. The fixture also contains unwanted marker text. | **P0 release blocker.** Keep raw response data private, but parse security-relevant cookie attributes before redaction or use typed allowlisted evidence fields. Never redacted entire headers before detectors need nonsecret attribute names. |
| Backup module failure has no usable reporting | `run_one_module` converts timeout to a failure result with an error string (`runner.py:109-118`). `ModuleResult.summary` defaults to empty (`base.py:67-75`). | Reproduced: empty summary plus timeout error. | **P0.** Add typed failure phase, retryability, safe diagnostic identifier, and top-level partial completion state. |
| Affected locations missing | `FindingCandidate.affected_url` is optional (`base.py:57`). Header and email finding constructors shown in current code do not populate it (`security_header_scanner.py:87-108`; `email_security_scanner.py:51-65`). | Reproduced for header/SPF fixture findings. | **P1.** Require a location appropriate to the rule: URL for HTTP, queried DNS name for mail, host/port for network. Use a typed location model rather than a nullable URL-only field. |
| SPF checked at web hostname | Email scanner uses `context.target_value` directly as the DNS name (`email_security_scanner.py:81-89`). | Reproduced: `www.hackthissite.org` is queried. | **P0.** Resolve registrable domain with a maintained Public Suffix List approach, record applicability, use MX/mail-domain discovery where possible, and return not-applicable for unrelated web hostnames. |
| Five A records but only one scanned | Validation sorts all addresses then returns only `resolved_ips[0]` (`target_validation.py:169-207`). | Reproduced: five addresses in DNS result; one `resolved_ip` in report. | **P1.** Report tested address set and explicit coverage limitation now; add opt-in all-address scanning later with per-address results and strict budgets. |
| TLS claim overstates coverage | A normal handshake records one negotiated protocol/cipher (`tls_scanner.py:153-187, 365-373`). It separately probes only deprecated versions (`tls_scanner.py:196-224, 308-338`). | Fixture states only TLS 1.2 negotiated. | **P1.** Rename/report this as negotiated-session evidence. Document it does not enumerate all protocol/cipher support; add controlled version/cipher benchmark tests. |
| Medium-confidence jQuery omitted from CVE correlation | Technology scanner marks CVE eligibility only for high confidence (`technology_scanner.py:94-113`). Correlator consumes only `cve_eligible` components (`cve_correlation_scanner.py:15-27`) although surfaced matches can themselves be medium confidence (`cve_correlation_scanner.py:103-125`). | Reproduced from fixture. | **P1.** Add a distinct candidate-CVE path for medium-confidence version evidence, never a confirmed vulnerability. Require explicit provenance and manual reachability verification. |
| Risk score lacks report provenance | CLI calculates only scalar score (`result_processing.py:23-45`); scorer has individual weighted contributions internally (`risk_scoring/calculator.py:210-278`). | Reproduced: JSON has 1.7 but no inputs/contributions. | **P1.** Serialize a versioned scoring breakdown, including formula version, contributors, factors, root-cause grouping, and non-contributors. |

## Focused test failures

1. `tests/unit/test_security_header_scanner.py::TestSecurityHeaderScanner::test_cookie_attribute_names_not_substrings` expected medium severity but received low.
2. `tests/unit/test_security_header_scanner.py::TestSecurityHeaderScanner::test_secure_cookie_not_reported` reports an insecure cookie even when `Secure`, `HttpOnly`, and `SameSite=Strict` are present.
3. `tests/unit/test_technology_scanner.py::TestTechnologyScanner::test_exact_php_session_cookie_is_candidate` cannot detect the expected PHP session cookie.
4. `tests/unit/test_cve_correlation_scanner.py::test_maps_fields_and_caps_findings_but_retains_all_raw_matches` expects high severity for fixture CVE data but receives low.

The first three failures share a likely direct root cause: headers are redacted by `safe_get` before the scanners parse cookie attributes/signatures. The fourth is a test/code contract mismatch that requires adjudication before changing either severity mapping or expected test data.

## Security controls observed

Verified controls include domain/IP validation with private, loopback, link-local, multicast, reserved, unspecified, and metadata ranges blocked (`target_validation.py:122-143`), connection-time revalidation (`target_validation.py:215-225`), a custom HTTP transport that pins the validated IP (`http_client.py:68-103`), same-origin redirect enforcement (`http_client.py:164-175`), TLS verification (`http_client.py:93-102`), bounded HTTP body reading (`http_client.py:195-220`), and module timeouts (`runner.py:109-118`).

Important qualification: module-specific raw sockets and non-GET request paths were not exhaustively traced in this phase. Their scope, retry, rate-limit, and evidence contracts must be audited rule by rule before any public release claim.

## Release assessment

**Verified fact:** focused tests currently fail and the fixture contains an unprominent module failure, inconsistent count, misleading mail-domain scope, and no score provenance.

**Code-based inference:** the early global header redaction is likely to create false positives and false negatives in multiple cookie/header-driven scanners.

**Recommendation:** the current project is **not ready for public testing**. It may continue only as a controlled development beta against authorized targets after the P0 corrections and local benchmark controls are completed.

## Prioritized pre-implementation plan

| Priority | Change | Acceptance evidence | Compatibility risk |
| --- | --- | --- | --- |
| P0 | Separate detector input from report redaction; define typed secret-bearing fields. | Cookie/header and technology tests pass; secret-redaction fixtures prove values do not leak. | Report evidence shape changes. |
| P0 | Add scan completion model: complete, partial, failed, cancelled; typed module error details. | A forced timeout renders partial status in JSON, HTML, SARIF, CSV, and Markdown. | Export schema version increase. |
| P0 | Correct email applicability and registrable-domain handling. | Local DNS fixtures cover apex, www, subdomain, MX, SPF, DMARC, no-record, and lookup failure. | Existing SPF findings may be suppressed/reclassified. |
| P1 | Normalize finding lifecycle, rule ID/version, typed location, and evidence requirements. | Invalid incomplete findings are rejected at construction/serialization. | Broad model migration. |
| P1 | Add candidate CVE correlations and risk-score provenance. | jQuery-like medium-confidence fixture produces candidate, not confirmed vulnerability; score contribution JSON is deterministic. | New categories and consumer updates. |
| P1 | Disclose multi-address coverage and add optional all-address mode. | Fixture with multiple A records documents one-address mode and validates opt-in aggregation. | Longer scans and changed report schema. |
| P2 | Build local benchmark manifest with positive/negative controls for each rule. | Pinned fixtures record expected finding, evidence, request cap, timeout, and safe control behavior. | New Docker/test maintenance burden. |
| P2 | Clean-install, package, schema, formatter, and CI verification. | Fresh Linux venv/pipx/Docker install plus JSON/SARIF validation and rendered report checks pass. | Release tooling work. |

## Required approval gate

No production-code change has been made. Approve the P0 and P1 plan before implementation. Benchmark design must be finalized before changing detection rules or making public-readiness claims.
