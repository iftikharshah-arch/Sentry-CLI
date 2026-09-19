# Public Readiness Integration Handoff

## Implemented scope

- Cookie detectors now consume value-free `Set-Cookie` metadata while response headers remain redacted. Security-header, technology, and CSRF checks use the safe metadata path.
- Added additive finding lifecycle, rule identity/version, and typed location fields; header, email, CSRF, and CVE findings populate them where implemented.
- Module failures now carry an error kind, retryability, and non-empty summary. JSON schema v5 adds completion state, failed module details, and risk-score provenance.
- Email checks use the apex for conventional `www.` targets and conservatively suppress arbitrary-subdomain policy claims without a Public Suffix List dependency.
- Medium-confidence version correlations are explicitly manual-review candidates and do not contribute to risk scoring as confirmed findings.
- Target validation retains all validated DNS answers; CLI port results disclose selected-address-only coverage. TLS output states that negotiated-session evidence is not full cipher/version enumeration.
- Added a local-only public-readiness benchmark manifest.

## Verification

```text
python -m compileall -q app
python -m pytest -p no:cacheprovider tests/unit/test_security_header_scanner.py tests/unit/test_technology_scanner.py tests/unit/test_email_security_scanner.py tests/unit/test_cve_correlation_scanner.py tests/unit/test_runner_module_selection.py tests/unit/test_risk_engine.py tests/unit/test_target_validation.py tests/unit/test_port_scanner.py tests/unit/test_tls_scanner.py tests/unit/test_csrf_scanner.py tests/unit/test_json_renderer.py -q
```

Result: `91 passed`. Four Python deprecation warnings are expected because the TLS scanner intentionally performs constrained TLS 1.0/1.1 probes.

## Remaining release boundaries

- This is not a claim of public-release readiness: no live targets, clean-install test, formatter-wide schema validation, or local benchmark measurements were run.
- A maintained Public Suffix List is still required before arbitrary subdomain mail-policy inference can be safely broadened.
- The backend orchestration path may only know the selected address; it therefore reports that limitation rather than fabricating complete DNS-address coverage.
