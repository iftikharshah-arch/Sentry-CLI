# Task 01 Redaction and Cookie Evidence

## Goal

Fix the verified defect where redaction occurs before scanners parse nonsecret `Set-Cookie` attributes and names, causing false positives and missed technology signals.

## You own

- `app/core/redaction.py`
- `app/engine/scanners/http_client.py`
- `app/engine/scanners/security_header_scanner.py`
- `app/engine/scanners/technology_scanner.py`
- Their direct unit tests only.

## Required behavior

1. Scanner logic must receive cookie names and attributes needed for detection before report serialization redaction.
2. Cookie values, authorization values, bearer tokens, passwords, and query secrets must never appear in final report output.
3. A fully secure session cookie must not produce an insecure-cookie finding.
4. A cookie whose name merely contains `secure` must not be treated as having the Secure attribute.
5. An exact `PHPSESSID` cookie remains a low-confidence technology signal without retaining its value.
6. Preserve response-size limits, redirect scope checks, TLS verification, and target validation.

## Do not

- Remove redaction globally.
- Expose raw `Set-Cookie` values in `CappedResponse`, findings, or report raw data.
- Change unrelated scanner rules or add dependencies.

## Verification

Run only:

```text
python -m pytest tests/unit/test_security_header_scanner.py tests/unit/test_technology_scanner.py -q
```

Add focused tests that demonstrate secret values are absent while attributes/names are available to detectors.

## Handoff

Create `HANDOFF_public_readiness_01.md` with changed files, exact test command/result, compatibility impact, and any unresolved concern.
