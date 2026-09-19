# Task 06 — Service-Fingerprint Evidence Model

## Your ownership boundary

You may create or edit only:

- `app/engine/scanners/service_fingerprint.py` (new)
- `tests/unit/test_service_fingerprint.py` (new)
- `docs/PORT_SCANNING.md` (additive changes only)
- `HANDOFF_round6_fingerprint_model.md` (new)

Do not edit `service_scanner.py`, registry, CVE correlator, CLI, or port scanner.

## Existing context

`service_scanner.py` currently discovers services from confirmed open TCP ports
and provides technology data to CVE correlation. New fingerprinting must be
conservative and serializable to existing module `raw_data`; it must not break
existing `detected_technologies` consumers.

## Required work

Define a reusable fingerprint representation with these fields:

- transport and port
- service/product name
- optional version
- evidence type: `banner`, `protocol_response`, `tls_certificate`, or `http_header`
- sanitized, maximum-length evidence snippet
- confidence: `high`, `medium`, or `low`
- optional CPE candidate only when real product/version evidence supports it

Provide serialization to a plain mapping suitable for `raw_data`.

## Non-negotiable quality rules

- Port number alone must never create a product/version fingerprint.
- Unknown product or version must remain unknown; never fabricate a CPE.
- Sanitize/redact Authorization, Cookie, Set-Cookie, token-like values, and
  oversized response material before storage.
- Use no network access and no new dependencies.

## Tests to add and run

Test valid and versionless fingerprints, serialization, evidence truncation,
secret/header redaction, invalid confidence/evidence type handling, and rejection
of a port-only product/version claim.

Run:

```text
python -m pytest -p no:cacheprovider tests/unit/test_service_fingerprint.py -q
```

## Handoff

Create `HANDOFF_round6_fingerprint_model.md` with changed files, tests/results,
serialized mapping shape, redaction rules, CPE policy, and integration notes.
