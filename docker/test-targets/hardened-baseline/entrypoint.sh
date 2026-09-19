#!/bin/sh
# Generates a self-signed cert on first start (not baked into the
# image, so it doesn't sit in image layers/version control) and then
# hands off to nginx's own entrypoint/CMD.
#
# This target is deliberately "correctly configured" in every OTHER
# respect (headers, protocol versions, ciphers, real 404s) despite
# using a self-signed cert -- tls_scanner's own severity table
# (HANDOFF_cliC_integration.md) rates self-signed as MEDIUM, not
# something that should ever be silent. A scanner run against this
# target should therefore show exactly one TLS finding (self-signed,
# medium) and otherwise be clean -- see TEST_TARGETS.md's expected-
# findings table. Do not swap this for a CA-signed cert to chase a
# fully-empty report; that would stop this target from being useful
# for confirming the self-signed-severity check specifically.

set -e

CERT_DIR=/etc/nginx/tls
CERT_FILE="$CERT_DIR/server.crt"
KEY_FILE="$CERT_DIR/server.key"

if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
  mkdir -p "$CERT_DIR"
  openssl req -x509 -nodes -newkey rsa:2048 \
    -keyout "$KEY_FILE" \
    -out "$CERT_FILE" \
    -days 825 \
    -subj "/CN=hardened-baseline.test-targets.local" \
    -addext "subjectAltName=DNS:hardened-baseline.test-targets.local,DNS:localhost"
fi

exec nginx -g "daemon off;"
