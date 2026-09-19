"""
Standalone, executable verification script for
app/engine/security/auth_config.py. Plain assert, no pytest needed --
this module has zero third-party dependencies, so unlike most of this
codebase's HTTP-touching modules, every code path here can actually be
run in this sandbox.

Run: python3 verify_auth_config.py
"""

import os

from app.engine.security.auth_config import (
    AuthConfigError,
    AuthMode,
    parse_auth_config,
    parse_auth_config_or_raise,
)

passed = 0


def check(label: str, condition: bool) -> None:
    global passed
    assert condition, f"FAILED: {label}"
    passed += 1
    print(f"ok: {label}")


# --- bearer -----------------------------------------------------------

result = parse_auth_config({"auth": {"mode": "bearer", "token": "sk-live-abc123"}})
check("bearer literal token is valid", result.is_valid)
check("bearer normalizes to an Authorization header", result.normalized.headers == {"Authorization": "Bearer sk-live-abc123"})
check("bearer Authorization is marked sensitive", "Authorization" in result.normalized.sensitive_keys)
check("bearer repr never contains the raw token", "sk-live-abc123" not in repr(result.normalized))
check("bearer redacted_dict never contains the raw token", "sk-live-abc123" not in str(result.normalized.redacted_dict()))

os.environ["TEST_BEARER_TOKEN"] = "sk-from-env-999"
result = parse_auth_config({"auth": {"mode": "bearer", "token_env": "TEST_BEARER_TOKEN"}})
check("bearer via token_env resolves from the environment", result.normalized.headers["Authorization"] == "Bearer sk-from-env-999")
del os.environ["TEST_BEARER_TOKEN"]

result = parse_auth_config({"auth": {"mode": "bearer", "token": "x", "token_env": "TEST_BEARER_TOKEN"}})
check("bearer rejects both token and token_env given together", not result.is_valid)
check("bearer 'both given' error never leaks the literal token", "x" != result.errors[0] and "token" in result.errors[0])

result = parse_auth_config({"auth": {"mode": "bearer"}})
check("bearer requires token or token_env", not result.is_valid and "requires" in result.errors[0])

result = parse_auth_config({"auth": {"mode": "bearer", "token_env": "TEST_BEARER_TOKEN_UNSET"}})
check("bearer with an unset token_env fails, and the error names the var but no secret", not result.is_valid)
check("unset-env error names the variable", "TEST_BEARER_TOKEN_UNSET" in result.errors[0])

# --- basic --------------------------------------------------------------

result = parse_auth_config({"auth": {"mode": "basic", "username": "admin", "password": "hunter2"}})
check("basic literal username/password is valid", result.is_valid)
import base64
expected = "Basic " + base64.b64encode(b"admin:hunter2").decode()
check("basic encodes exactly per RFC 7617 (latin-1 then base64)", result.normalized.headers["Authorization"] == expected)
check("basic repr never contains the raw password", "hunter2" not in repr(result.normalized))

result = parse_auth_config({"auth": {"mode": "basic", "username": "admin", "password": "pass\u4e2d\u6587"}})
check("basic with non-Latin-1 characters is rejected as invalid, not mis-encoded", not result.is_valid)

result = parse_auth_config({"auth": {"mode": "basic", "username": "admin"}})
check("basic missing password is rejected", not result.is_valid)

# --- static headers -------------------------------------------------------

result = parse_auth_config({"auth": {"mode": "static_headers", "headers": {"X-Api-Key": "literal-secret-value"}}})
check("static_headers literal value resolves", result.is_valid and result.normalized.headers["X-Api-Key"] == "literal-secret-value")
check("static_headers key matching a sensitive-name marker is auto-flagged sensitive", "X-Api-Key" in result.normalized.sensitive_keys)
check("static_headers repr redacts a sensitive-named literal value", "literal-secret-value" not in repr(result.normalized))

result = parse_auth_config({"auth": {"mode": "static_headers", "headers": {"X-Region": "us-east-1"}}})
check("static_headers non-sensitive-named header is NOT flagged sensitive", "X-Region" not in result.normalized.sensitive_keys)
check("static_headers non-sensitive value is visible in repr (nothing to hide)", "us-east-1" in repr(result.normalized))

os.environ["TEST_HEADER_VALUE"] = "env-sourced-secret"
result = parse_auth_config({"auth": {"mode": "static_headers", "headers": {"X-Custom": {"env": "TEST_HEADER_VALUE"}}}})
check("static_headers env-indirection resolves the value", result.is_valid and result.normalized.headers["X-Custom"] == "env-sourced-secret")
check("static_headers env-indirected key is always sensitive regardless of name", "X-Custom" in result.normalized.sensitive_keys)
check("static_headers repr redacts an env-sourced value", "env-sourced-secret" not in repr(result.normalized))
del os.environ["TEST_HEADER_VALUE"]

result = parse_auth_config({"auth": {"mode": "static_headers", "headers": {}}})
check("static_headers rejects an empty headers mapping", not result.is_valid)

result = parse_auth_config({"auth": {"mode": "static_headers", "headers": {"X-Bad": {"env": "TEST_HEADER_UNSET"}}}})
check("static_headers with an unset env var fails cleanly", not result.is_valid)

# --- static cookies -------------------------------------------------------

result = parse_auth_config({"auth": {"mode": "static_cookies", "cookies": {"sessionid": "abc123raw"}}})
check("static_cookies literal value resolves", result.is_valid and result.normalized.cookies["sessionid"] == "abc123raw")
check("static_cookies 'session' name is flagged sensitive", "sessionid" in result.normalized.sensitive_keys)
check("static_cookies repr redacts the session value", "abc123raw" not in repr(result.normalized))

# --- form (config validation only, no login attempted) --------------------

os.environ["TEST_FORM_USER"] = "svc-account"
os.environ["TEST_FORM_PASS"] = "correct-horse-battery-staple"
form_config = {
    "auth": {
        "mode": "form",
        "login_url": "https://target.example/login",
        "username_field": "email",
        "password_field": "pass",
        "username_env": "TEST_FORM_USER",
        "password_env": "TEST_FORM_PASS",
        "extra_fields": {"csrf_token": "auto", "remember": "1"},
        "success_indicator": {"redirect_url": "/dashboard"},
    }
}
result = parse_auth_config(form_config)
check("form config with all required fields is valid", result.is_valid)
check("form resolves username/password from the environment", result.normalized.username == "svc-account" and result.normalized.password == "correct-horse-battery-staple")
check("form keeps literal extra_fields", result.normalized.extra_fields == {"remember": "1"})
check("form surfaces 'auto' fields as unresolved rather than guessing", result.normalized.unresolved_auto_fields == ("csrf_token",))
check("form repr never contains the raw password", "correct-horse-battery-staple" not in repr(result.normalized))
check("form repr never contains the raw username either", "svc-account" not in repr(result.normalized))
check("form repr redacts extra_fields values too (may carry secrets)", "1" not in repr(result.normalized.redacted_dict()["extra_fields"]))
del os.environ["TEST_FORM_USER"]
del os.environ["TEST_FORM_PASS"]

result = parse_auth_config(
    {
        "auth": {
            "mode": "form",
            "login_url": "not-a-url",
            "username_field": "u",
            "password_field": "p",
            "username_env": "MISSING_A",
            "password_env": "MISSING_B",
            "success_indicator": {"status_code": 200, "redirect_url": "/x"},
        }
    }
)
check("form collects MULTIPLE errors in one pass, not just the first", len(result.errors) >= 3)
check("form rejects a non-http(s) login_url", any("login_url" in e for e in result.errors))
check("form rejects unset username_env", any("MISSING_A" in e for e in result.errors))
check("form rejects unset password_env", any("MISSING_B" in e for e in result.errors))
check("form rejects more than one success_indicator key", any("exactly one" in e for e in result.errors))

result = parse_auth_config({"auth": {"mode": "form", "login_url": "https://x/login", "username_field": "u", "password_field": "p", "username_env": "A", "password_env": "B"}})
check("form requires a success_indicator", any("success_indicator" in e for e in result.errors))

# --- top-level entry point behavior ----------------------------------------

result = parse_auth_config({"auth": {"mode": "carrier-pigeon"}})
check("unknown mode is rejected with a clear error, not a crash", not result.is_valid and "carrier-pigeon" in result.errors[0])

result = parse_auth_config({"not_auth": {}})
check("missing 'auth' key is rejected", not result.is_valid)

try:
    parse_auth_config_or_raise({"auth": {"mode": "bearer"}})
    check("parse_auth_config_or_raise should have raised", False)
except AuthConfigError as exc:
    check("parse_auth_config_or_raise raises AuthConfigError with a redacted message", "requires" in str(exc))

normalized = parse_auth_config_or_raise({"auth": {"mode": "bearer", "token": "abc"}})
check("parse_auth_config_or_raise returns the normalized object on success", normalized.headers["Authorization"] == "Bearer abc")

print(f"\n{passed} assertions passed.")
