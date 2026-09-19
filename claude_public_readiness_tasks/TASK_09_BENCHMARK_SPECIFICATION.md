# Task 09 Benchmark Specification and Fixtures

## Goal

Create a repeatable, safe benchmark specification for validating report accuracy after integration. Do not claim measured accuracy.

## You own

- New files only under `tests/fixtures/public_readiness/`
- New documentation under `docs/` or this task directory
- A direct fixture/manifest validation test if useful.

## Required behavior

1. Provide a manifest of safe local/mock cases for headers, cookies, CSRF, SPF/DMARC, CVE candidates, address coverage, and TLS evidence limitations.
2. For each case state the expected finding metadata, request cap, and timeout cap.
3. Specify five-repeat measurement methodology for false-positive, false-negative, coverage, and stability results.
4. Clearly distinguish planned benchmarks from observed metrics.

## Do not

- Change application source, scanner behavior, dependencies, Docker setup, or CI.
- Include public domains, real credentials, exploit payloads, or unbounded requests.

## Verification

If a manifest parser is added, it must use existing dependencies/stdlib and have one direct test. Otherwise validate the file format manually and state how.

## Handoff

Create `HANDOFF_public_readiness_09.md` listing fixtures, expected metadata, and what still needs a local test environment.
