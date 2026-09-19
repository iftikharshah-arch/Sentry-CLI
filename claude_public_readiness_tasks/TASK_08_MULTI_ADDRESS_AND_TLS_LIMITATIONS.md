# Task 08 Multi-address Coverage and TLS Limits

## Goal

Make address coverage and TLS evidence limitations explicit without widening the scanner into an uncontrolled multi-host scan.

## You own

- `app/engine/target_validation.py`
- `app/engine/scanners/port_scanner.py`
- `app/engine/scanners/tls_scanner.py`
- Their direct unit tests.

## Required behavior

1. Retain strict target validation and connect-time revalidation.
2. Preserve current selected-address behavior, but add accurate metadata for all resolved addresses and which were not scanned.
3. State whether TLS evidence is one negotiated connection or complete version/cipher coverage.
4. Preserve the existing weak-protocol probe behavior and its limitations.
5. Never claim all resolved addresses were scanned unless this task actually implements an explicitly bounded, tested mode.

## Do not

- Add a default all-address scan mode.
- Weaken SSRF/private-address protections or DNS rebinding checks.
- Add dependencies or change unrelated scanners.

## Verification

Use mocked multi-address DNS and TLS contexts. Run only target-validation, port-scanner, and TLS-scanner unit tests.

## Handoff

Create `HANDOFF_public_readiness_08.md` with raw-output fields, selected/unscanned semantics, and TLS coverage wording.
