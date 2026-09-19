# HANDOFF — cliD — Round 4 integration

## STATUS

- IMPLEMENTED: Yes — all 10 Round 4 scanners and the shared credentials helper are integrated.
- STATICALLY REVIEWED: Yes — contracts, metadata, raw data, purity, fingerprints, registry keys, and documented overlaps checked.
- EXECUTED: `compileall` exit 0; six module test scripts executed successfully.
- NOT VERIFIED: Four submitted scripts could not start because the available Python runtime lacks declared project dependencies. Two temporary dependency-install attempts stopped before installing files, so no retry loop was continued.

## FILES APPLIED

1. `dns_zone_transfer_scanner.py`
2. `exposed_service_scanner.py`
3. `backup_exposure_scanner.py`
4. `smtp_relay_scanner.py`
5. `credentials.py` and `default_credential_scanner.py`
6. `file_upload_scanner.py`
7. `session_security_scanner.py`
8. `ftp_scanner.py`
9. `graphql_scanner.py`
10. `cve_correlation_scanner.py` from Phase 1

The nine submitted handoffs and standalone test scripts were retained at the backend root.

## REGISTRY

One coherent edit added all entries. Final Round 4 order is:

`dns_zone_transfer_scanner`, `exposed_service_scanner`, `backup_exposure_scanner`, `smtp_relay_scanner`, `default_credential_scanner`, `file_upload_scanner`, `session_security_scanner`, `ftp_scanner`, `graphql_scanner`, `cve_correlation_scanner`.

AST verification: `MODULE_COUNT=33`, `UNIQUE_COUNT=33`, collision-check exit 0. CVE correlation remains after both version-producing scanners.

## CONFLICTS RESOLVED

### Credentials chain

- Prompt 5 signature is `common_credential_pairs(service: str | None = None) -> list[tuple[str, str]]`.
- Prompt 8's fallback matches exactly; the real module now imports normally and the fallback is inactive.
- Prompt 2 does not use credentials. No calling-code change was required.

### Duplicate findings

- `exposed_service_scanner` suppresses Redis/MongoDB findings already reported by prior `service_scanner` results and records this in `raw_data`. It retains independent coverage otherwise.
- `ftp_scanner` does the same for anonymous FTP. Its vulnerable-banner and default-credential checks remain independent.
- This prevents duplicate risk contribution without removing fallback coverage.

### CVE backend overlap

The backend retains its established post-pipeline CVE cache/link persistence path, while the new scanner supplies standalone CLI findings. Consolidating these would require a Finding/CVE persistence redesign and was not attempted in this additive round.

## GATEKEEPER CHECKS

### Metadata and raw data

- All 10 modules inspected using AST.
- All 16 `FindingCandidate` sites populate `finding_type`, `confidence`, `verification_status`, and `detection_method`.
- Every `ModuleResult` site populates `raw_data`.
- Violations: none.

### Engine purity

Grep for `app.db`, `app.api`, `sqlalchemy`, and `fastapi` across the ten scanner files returned no matches.

### Fingerprints

`affected_url` values are stable target/service/path URLs. No timestamps, nonces, tokens, or other volatile response values are used. CVE correlation reasonably leaves it unset because its evidence is component-level.

### Compilation

```text
python -m compileall app tests
COMPILEALL_EXIT_CODE=0
```

Focused final compilation of the two reconciled modules and registry also exited 0.

### Module tests

Passed:

- Backup exposure: all assertions passed.
- Default credentials: 33 assertions passed.
- Session security: 13/13 passed.
- FTP: 8/8 passed, including after reconciliation.
- GraphQL: 10/10 passed.
- CVE correlation: 2/2 assertion groups passed.

Unable to start due to missing runtime imports (before scanner assertions ran):

- DNS zone transfer: missing `dns` (`dnspython`).
- Exposed service: missing `pydantic_settings`.
- SMTP relay: missing `dns` (`dnspython`).
- File upload: missing `httpx`.

Their scanner and test files passed static compilation. Rerun these four scripts after installing `requirements.txt` in the normal project environment.

## FILES CREATED

- Nine submitted scanner modules and `credentials.py`
- Nine submitted standalone tests and handoffs
- `test_cve_correlation_scanner_manual.py`
- `HANDOFF_cliD_integration.md`

## FILES MODIFIED

- `app/engine/scanners/registry.py`
- `app/engine/scanners/exposed_service_scanner.py`
- `app/engine/scanners/ftp_scanner.py`
- Phase 1: `app/services/cve_intelligence/correlator.py`

## KNOWN LIMITATIONS

- No live target or external CVE service was contacted.
- Four test scripts still need execution with normal project dependencies installed.
- Backend and CLI CVE output/persistence paths remain separate as documented above.
- Human controlled-Docker validation remains appropriate for real protocol behavior.
