# Task 03 Email Domain Applicability

## Goal

Prevent SPF/DMARC findings for a web host such as `www.example.org` from being presented as policy findings for that hostname.

## You own

- `app/engine/scanners/email_security_scanner.py`
- Its direct unit tests.

## Required behavior

1. Separate the scanned web hostname from the domain actually queried for mail policy.
2. Never report an SPF-missing finding merely because `www.example.org` has no SPF record.
3. DNS failure must be inconclusive/error evidence, not evidence that a policy is absent.
4. When an appropriate policy domain cannot be determined safely with current dependencies, suppress the claim and document the limitation rather than guessing.
5. Preserve existing valid apex-domain checks.

## Do not

- Add a public-suffix dependency.
- Change other scanners, global target validation, or report format.
- Treat an IP literal as a mail domain.

## Verification

Use mocked DNS tests for apex, `www` host, DNS failure, and IP literal cases. Run only this scanner's unit test file.

## Handoff

Create `HANDOFF_public_readiness_03.md` with changed files, test result, policy-domain rule, and known limitation.
