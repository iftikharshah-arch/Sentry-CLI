# hardened-baseline

A small, deliberately **correctly-configured** nginx instance -- the
"should produce zero findings" control from the shared task-pack
preamble's ground rule 3. Built here rather than pulled from a public
image because no widely-available public image is guaranteed to stay
hardened as its base image is patched, and because the point is a
target whose exact configuration this repo controls and documents.

## Why each piece exists

| Config line | What it defeats | Which scanner module cares |
|---|---|---|
| `server_tokens off;` | nginx version disclosure | `technology_scanner` (should find "nginx present", NOT a confirmed version) |
| HTTP(80) -> HTTPS(443) 301 redirect | serving content unencrypted | `tls_scanner` / `header_scanner` |
| `ssl_protocols TLSv1.2 TLSv1.3;` | protocol downgrade | `tls_scanner` |
| explicit modern `ssl_ciphers` list | weak-cipher findings | `tls_scanner` |
| `Strict-Transport-Security` header | missing-HSTS finding | `security_header_scanner` |
| `X-Content-Type-Options: nosniff` | MIME-sniffing finding | `security_header_scanner` |
| `X-Frame-Options: DENY` | clickjacking finding | `security_header_scanner` |
| `Content-Security-Policy` | missing-CSP finding | `security_header_scanner` |
| `Referrer-Policy` | referrer-leak finding | `security_header_scanner` |
| `Permissions-Policy` | missing-permissions-policy finding | `security_header_scanner` |
| exactly 2 real `location` blocks, no catch-all | wildcard/soft-404 false positives | `directory_scanner`, `sensitive_file_scanner` |

## The one intentional exception: the TLS certificate

`entrypoint.sh` generates a **self-signed** certificate at container
start. Per the severity table already documented in
`HANDOFF_cliC_integration.md` (expired/hostname-mismatch = high,
self-signed/untrusted-chain/not-yet-valid = medium), a self-signed
cert is a real, if lower-severity, finding -- so a fully accurate
`tls_scanner` run against this target should report exactly **one**
finding (self-signed cert, medium) and nothing else. This is
deliberate: it gives accuracy testing a specific, known, non-zero
finding to confirm gets classified at the right severity, in addition
to the target's other role as a "should be otherwise silent" control.
Do not swap in a CA-signed cert to chase a fully-empty report -- that
would remove the one case this target exists to also cover.

## Status

Written and reviewed against `nginx:1.27-alpine`'s and OpenSSL's
documented, standard behavior. **Not built or run** -- the sandbox
this was authored in has neither a `docker` binary nor network egress
to pull `nginx:1.27-alpine` or `apk add openssl`'s package index (see
the parent `docker-compose.test-targets.yml`'s header comment and
`HANDOFF_claude8_module_skip_and_test_harness.md` for the exact
commands/output that confirmed this). Whoever runs
`docker compose -f docker/docker-compose.test-targets.yml up --build`
first should treat that as this config's real first execution.
