# Task 06 CVE Candidate Classification

## Goal

Allow medium-confidence version fingerprints to surface as clearly labeled CVE candidates, never as confirmed application vulnerabilities.

## You own

- `app/engine/scanners/technology_scanner.py`
- `app/engine/scanners/cve_correlation_scanner.py`
- Their direct unit tests.

## Required behavior

1. Keep high-confidence version matches eligible for the current reportable correlation path.
2. Add a separate candidate path for medium-confidence version evidence with provenance, manual-review requirement, and no exploitation/reachability claim.
3. Do not fabricate CPEs, CVEs, versions, or affected-code evidence.
4. Keep unknown/no-version components out of correlation.
5. Resolve the existing severity expectation mismatch in `test_cve_correlation_scanner.py` only after tracing `cvss_to_severity`; change test or code only with evidence.

## Verification

Add a jQuery-like medium-confidence fixture. Run only technology and CVE correlation unit tests.

## Handoff

Create `HANDOFF_public_readiness_06.md` explaining the final distinction among version match, candidate, confirmed vulnerability, reachability, and exploitation.
