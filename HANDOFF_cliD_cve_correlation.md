# HANDOFF — cliD — CVE correlation scanner

## STATUS

- IMPLEMENTED: Yes
- STATICALLY REVIEWED: Yes
- EXECUTED: `compileall` passed for the new scanner, correlator change, and focused test file.
- NOT VERIFIED: Focused pytest execution was unavailable because the bundled Python runtime has neither `pytest` nor `sqlalchemy`. No network lookup or live target was used.

## FILES CREATED

- `app/engine/scanners/cve_correlation_scanner.py`
- `tests/unit/test_cve_correlation_scanner.py`
- `HANDOFF_cliD_cve_correlation.md`

## FILES MODIFIED

- `app/services/cve_intelligence/correlator.py`
- `app/engine/scanners/registry.py`

## IMPLEMENTATION

- Reads the confirmed real shapes from:
  - `technology_scanner.raw_data["technologies"]`
  - `service_scanner.raw_data["detected_technologies"]`
- `header_scanner` was inspected but contributes no parsed product/version pair, so it is not guessed from raw headers here.
- Reuses `CVECorrelator.correlate()` and `cvss_to_severity()`; no parallel CVE lookup was added.
- `CVECorrelator(session=None)` is the only service-interface addition. It disables only repository write-through for the standalone CLI. Existing backend construction with an `AsyncSession` and its cache behavior remain unchanged.
- Only correlator matches already marked `reportable` (exact/in-range affected-version evidence) become findings. Keyword, missing-range, out-of-range, and CIRCL product-only candidates remain visible in `raw_data` but do not become vulnerability claims.
- Finding contract:
  - category: `known_vulnerable_component`
  - finding_type: `known_vulnerability`
  - verification_status: `confirmed_version_match`
  - detection_method: `cve_database_version_correlation`
  - description explicitly says this is not a verified exploit.
- CVSS uses the existing NVD severity helper; absent/zero scores fall back to `info` for the scanner finding contract.
- Detection confidence remains high only when both the fingerprint and CVE affected-version evidence are high; otherwise it is reduced to medium.

## CAP

`MAX_FINDINGS_PER_COMPONENT = 5`. Reportable matches are ordered by CVSS score, then publication date. Five keeps CLI output actionable while retaining every considered CVE, its surfaced flag, match basis, and capped counts in `raw_data`.

## REGISTRY DIFF

```diff
+from app.engine.scanners.cve_correlation_scanner import CVECorrelationScanner
 MODULE_EXECUTION_ORDER = [
     ...
+    "cve_correlation_scanner",
 ]
 REGISTRY = {
     ...
+    "cve_correlation_scanner": CVECorrelationScanner(),
 }
```

The module is last because its required version-producing modules must finish first.

## TARGETED VERIFICATION

- Static compilation: passed.
- Focused test covers field mapping, a real five-of-seven cap assertion, preservation of all seven raw matches, and the clean no-version no-op.
- Test execution command attempted once and stopped after the environment reported `No module named pytest`; dependency probing also reported `No module named sqlalchemy`.

## KNOWN LIMITATIONS

- Live NVD/CIRCL behavior was deliberately not exercised.
- The backend ScanManager still has its pre-existing post-pipeline CVE enrichment/persistence path. The new scanner is required for standalone CLI output; backend deduplication/link-persistence reconciliation should be handled during Phase 2 integration rather than redesigning the established persistence workflow during Job 1.
