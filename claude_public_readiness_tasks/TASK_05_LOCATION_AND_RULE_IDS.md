# Task 05 Location and Rule IDs for Header Email and CSRF

## Goal

Adopt accurate rule identity and affected-location metadata for the three report paths that produced null locations.

## You own

- `app/engine/scanners/security_header_scanner.py`
- `app/engine/scanners/email_security_scanner.py`
- `app/engine/scanners/csrf_scanner.py`
- Their direct tests.

## Required behavior

1. Set stable, documented rule IDs for every finding produced by these three modules.
2. Populate location based on evidence: base URL for headers, action URL for CSRF, queried DNS name for email.
3. Ensure a missing Permissions Policy never appears as corroboration for missing X Content Type Options.
4. Keep CSRF as a static, unverified observation unless active verification is explicitly added in a later authorized-lab task.
5. Do not depend on Task 04 classes at runtime; use existing additive fields when necessary and document the integration point.

## Verification

Run direct unit tests for the three modules and add null-location regression tests.

## Handoff

Create `HANDOFF_public_readiness_05.md` listing every assigned rule ID and its evidence predicate.
