# Task 08 — HTTP and TLS Fingerprint Helpers

## Your ownership boundary

You may create or edit only:

- `app/engine/scanners/http_tls_fingerprints.py` (new)
- `tests/unit/test_http_tls_fingerprints.py` (new)
- `HANDOFF_round6_http_tls_fingerprints.md` (new)

Do not edit `service_scanner.py`, `tls_scanner.py`, crawler code, port scanner,
registry, CLI, settings, or profiles.

## Existing context

The project already has HTTP/TLS scanning modules. This task creates narrowly
scoped helpers for service identification only. They must not become a crawler,
vulnerability scanner, redirect follower, or duplicate TLS assessment module.

## Required scope

Implement reusable helpers for:

- a bounded HTTP fingerprint request: `HEAD /`, with minimal `GET /` fallback
  only when HEAD is unsupported or provides no usable metadata;
- parsing an HTTP status line, `Server`, bounded `X-Powered-By`, and a short HTML
  title only;
- TLS metadata normalization: negotiated protocol, ALPN, certificate subject/SAN
  summary, issuer summary, and expiry date;
- SNI support when a suitable hostname exists, without assuming every target has
  a public DNS name.

Use Task 06’s fingerprint model where compatible, or document a direct adapter.

## Non-negotiable quality and safety rules

- Do not follow redirects.
- Do not retain cookies, Authorization values, query strings, full HTML, or
  response bodies beyond the tightly bounded title extraction.
- Do not claim a product/version without a returned header/banner/certificate
  evidence source.
- Use bounded timeouts and reads; no dependencies beyond the existing project.
- No public-target tests.

## Tests to add and run

Test header parsing, malformed response handling, title-size cap, secret/header
redaction, no-redirect behavior, TLS metadata normalization, and empty data.

Run:

```text
python -m pytest -p no:cacheprovider tests/unit/test_http_tls_fingerprints.py -q
```

## Handoff

Create `HANDOFF_round6_http_tls_fingerprints.md` with changed files, tests/results,
request/fallback behavior, evidence and redaction limits, SNI policy, and adapter
contract for Task 09.
