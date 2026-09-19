# Round 5 Integration Handoff

## Status

Round 5 implementation and integration are complete in this project copy. The work is additive: the existing scanner architecture and established authentication path were preserved.

## Integrated capabilities

- Built-in scan profiles (`safe`, `standard`, `web`, `network`, `full`, `ci`) with CLI selection, validation, precedence rules, and a `profiles` listing command.
- Bounded, same-origin crawler module with HTML form/link discovery and conservative inline-JavaScript route extraction. It is registered ahead of active web scanners and publishes its endpoint inventory through normal module `raw_data`/`prior_results` contracts.
- Finding deduplication and evidence merging at the CLI result boundary. Canonical findings retain `corroborated_by` and `affected_urls` provenance.
- Recursive secret redaction at the final CLI result/JSON serialization boundary.
- Authentication configuration validation library for bearer, basic, static-header, cookie, and form-login descriptions. Compatibility imports are provided without replacing the scanner's already-working runtime auth implementation.
- Offline `doctor` command and diagnostic core for Python, dependencies, writable output, config, registry, and optional CVE-source readiness.
- Structured remediation catalog incorporated into report finding data. Every literal scanner finding category currently has a catalog entry.
- Offline local fixture applications for the Round 4 upload, session, and GraphQL scanners.
- Core dependency metadata and a CI step for the new pure/offline verification scripts.

## Principal files

- `app/engine/finding_dedup.py`
- `app/cli/result_processing.py`
- `app/engine/scan_profiles.py`
- `app/engine/profile_resolution.py`
- `app/engine/scanners/crawler_scanner.py`
- `app/engine/crawler/`
- `app/core/redaction.py`
- `app/cli/auth_config.py`
- `app/cli/commands/doctor.py`
- `app/cli/commands/doctor_core.py`
- `app/services/report_generation/finding_catalog.py`
- `tests/fixtures/round5/`
- `tests/fixtures/dedup/`

Shared integration changes were made in the scanner registry, CLI entry point, JSON formatter, report data assembler, finding candidate model, configuration documentation, dependency metadata, and CLI workflow.

## Verification performed

- `python -m compileall -q app tests` — passed.
- Scan-profile manual checks — 12 passed, 0 failed; all 34 registered modules resolved.
- Deduplication fixture checks — 4 passed, 0 failed.
- Redaction checks — 22 passed, 0 failed.
- HTML parser checks — all passed.
- JavaScript route parser checks — all passed.
- Authentication configuration checks — 46 passed.
- Doctor-core checks — 29 passed, 0 failed.
- Static literal finding-category audit — 45 categories emitted, 45 cataloged, none missing.

No live target scanning and no broad repository test suite were run, per the execution instructions.

## Final completion addendum

The initially deferred integrator work was subsequently completed:

- Crawler discovery is now consumed conservatively by existing scanners. SQLi, XSS, and SSTI select one matching discovered query endpoint to avoid silently multiplying their probe budgets. SSRF, command injection, CSRF, and file-upload scanners consume bounded discovered paths.
- The shared authenticated HTTP transport is active across HTTP scanners (with anonymous IDOR probes intentionally excluded). Runtime auth now accepts bearer, basic, static headers, static cookies, legacy combined static mode, and validated form login.
- Read-only `config path`, `config show`, and `config validate` commands were added.
- `requirements-cli.lock` provides exact standalone CLI dependency versions and CI installs from it.
- `tests/fixtures/round5/run_smoke_tests.py` executes upload, session, and GraphQL fixture behavior over loopback HTTP.
- Deduplicated CLI results now receive an overall risk score. Independent corroboration provides a small, capped uplift only for already-credible evidence; it cannot promote weak/unverified evidence. JSON schema v4 exposes the score and provenance.
- Suppression filtering recomputes risk so removed accepted-risk findings cannot continue affecting the score.

Additional verification:

- Final integration seam assertions — 6 passed.
- Round 5 executable fixture runner — 4 passed.
- Existing risk-engine and risk-display test methods — 27 passed by direct invocation.
- Final `compileall` — passed.
- The available bundled Python did not include pytest, so those pure test methods were invoked directly; CI installs pytest and runs the normal suite.

## Environment notes and boundaries

- The bundled verification interpreter does not contain `httpx`, `dnspython`, `pydantic-settings`, `typer`, or `rich`; doctor correctly reports those as missing. Install the project dependencies in the real virtual environment before CLI smoke testing.
- The crawler intentionally does not fetch external JavaScript files. This keeps its request surface bounded; it extracts routes from fetched HTML/inline content only.
- Endpoint adoption is intentionally bounded rather than exhaustive. This preserves the scanner's request-budget and non-fuzzing posture.

## Suggested manual smoke checks

After installing dependencies in the project's normal environment:

1. Run `python -m app.cli.main doctor` and confirm only environment-appropriate warnings remain.
2. Run `python -m app.cli.main profiles`.
3. Run an authorized local scan with `--profile safe`, then `--profile web`, against the local fixture environment.
4. Export JSON and a report, confirming secrets are redacted, duplicate findings contain provenance, and catalog remediation appears in report data.
