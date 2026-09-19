# Task 07 — Safe TCP Service Probe Helpers

## Your ownership boundary

You may create or edit only:

- `app/engine/scanners/tcp_service_probes.py` (new)
- `tests/unit/test_tcp_service_probes.py` (new)
- `HANDOFF_round6_tcp_service_probes.md` (new)

Do not edit `service_scanner.py`, `port_scanner.py`, registry, settings, CLI, or
files owned by Tasks 04–06.

## Existing context

Existing service detection already has some banners and protocol checks. This task
creates isolated helpers that Task 09 can adopt without a large scanner rewrite.
The helpers must return either Task 06’s fingerprint model or a clearly documented
adapter-compatible mapping.

## Required scope

Implement bounded, non-destructive parsing/probe helpers for:

- SSH, FTP, SMTP, POP3, IMAP
- Redis, MySQL, PostgreSQL
- Memcached, Elasticsearch, MongoDB

Use only native greeting, capability, version, or minimal read-only information
requests appropriate to the protocol. Return a neutral no-fingerprint result for
invalid, unsupported, empty, or malformed responses.

## Non-negotiable safety rules

- Do not attempt usernames/passwords or default credentials.
- Do not write data, change configuration, execute shell commands, or enumerate
  sensitive databases/documents.
- Apply strict timeout and response-size bounds.
- Parse version/product only from actual returned protocol evidence.
- Make reader/writer/transport injection possible so unit tests need no network.

## Tests to add and run

Test representative valid responses, malformed responses, empty/timeout behavior,
response-size cap, and emitted request bytes. Include assertions that no write,
authentication, configuration, or destructive request is issued.

Run:

```text
python -m pytest -p no:cacheprovider tests/unit/test_tcp_service_probes.py -q
```

## Handoff

Create `HANDOFF_round6_tcp_service_probes.md` with changed files, tests/results,
per-protocol request behavior, safety limitations, response caps, and adapter API.
