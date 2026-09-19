"""
Compact synthetic test script for graphql_scanner.py (Round 4, Prompt 9).

httpx is not installable in this sandbox (no network egress) -- see
NOT VERIFIED in the handoff. This stubs a minimal fake `httpx` module
in sys.modules (just enough surface for the module-level imports in
graphql_scanner.py / http_client.py to succeed: AsyncClient, Limits,
and the three exception classes) purely so the two PURE functions
under test -- parse_introspection_response and
depth_limit_appears_absent, neither of which touches httpx at all --
can be exercised directly with real CappedResponse instances. No
actual network I/O happens anywhere in this script.

5-10 sharp assertions, not exhaustive coverage, per EFFICIENCY RULES.
Run: python3 test_graphql_scanner_manual.py
"""

import sys
import types

# --- minimal httpx stub, just enough for imports to succeed ---
_fake_httpx = types.ModuleType("httpx")


class _FakeAsyncClient:
    def __init__(self, *a, **kw):
        pass


class _FakeLimits:
    def __init__(self, *a, **kw):
        pass


class TimeoutException(Exception):
    pass


class TransportError(Exception):
    pass


class HTTPError(Exception):
    pass


_fake_httpx.AsyncClient = _FakeAsyncClient
_fake_httpx.Limits = _FakeLimits
_fake_httpx.TimeoutException = TimeoutException
_fake_httpx.TransportError = TransportError
_fake_httpx.HTTPError = HTTPError
sys.modules["httpx"] = _fake_httpx

# --- minimal app.config.settings stub (pydantic isn't installable
# either in this sandbox) -- only the two constants http_client.py /
# graphql_scanner.py's local _safe_post_json actually read. ---
_fake_settings_module = types.ModuleType("app.config.settings")


class _FakeSettings:
    SCANNER_HTTP_TIMEOUT_SECONDS = 10
    SCANNER_HTTP_MAX_RESPONSE_BYTES = 5_000_000


def get_settings():
    return _FakeSettings()


_fake_settings_module.get_settings = get_settings
sys.modules["app.config.settings"] = _fake_settings_module
sys.modules["app.config"] = types.ModuleType("app.config")
sys.modules["app.config"].settings = _fake_settings_module

from app.engine.scanners.graphql_scanner import (  # noqa: E402
    depth_limit_appears_absent,
    parse_introspection_response,
)
from app.engine.scanners.http_client import CappedResponse  # noqa: E402


def _resp(text, status=200, truncated=False):
    return CappedResponse(status_code=status, headers={}, text=text, truncated=truncated, elapsed_seconds=0.01)


passed = 0
failed = 0


def check(label, condition):
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS: {label}")
    else:
        failed += 1
        print(f"FAIL: {label}")


# --- Check 1: introspection ---

introspection_enabled = _resp(
    '{"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}, {"name": "String"}]}}}'
)
result = parse_introspection_response(introspection_enabled)
check("introspection-enabled: parsed, non-None", result is not None)
check("introspection-enabled: type names captured", result is not None and result.type_names == ["Query", "User", "String"])

introspection_disabled = _resp(
    '{"errors": [{"message": "GraphQL introspection is not allowed"}]}'
)
result_disabled = parse_introspection_response(introspection_disabled)
check("introspection-disabled: yields None (no finding)", result_disabled is None)

# 40 types -> capped at 30 with 10 omitted
many_types = _resp(
    '{"data": {"__schema": {"types": [' + ",".join(f'{{"name": "T{i}"}}' for i in range(40)) + "]}}}"
)
result_many = parse_introspection_response(many_types)
check(
    "introspection-enabled: sample capped at 30, 10 omitted",
    result_many is not None and len(result_many.type_names) == 30 and result_many.truncated_count == 10,
)

# --- Check 2: depth-limit absence probe ---

depth_limit_present = _resp('{"errors": [{"message": "Query exceeds maximum operation depth of 5"}]}')
check("depth-limit-present: rejection detected -> absent==False (no finding)", depth_limit_appears_absent(depth_limit_present) is False)

depth_limit_present_variant = _resp('{"errors": [{"message": "query complexity too high"}]}')
check(
    "depth-limit-present (complexity phrasing): rejection detected -> absent==False",
    depth_limit_appears_absent(depth_limit_present_variant) is False,
)

depth_limit_absent = _resp('{"data": {"__type": {"fields": [{"type": {"fields": null}}]}}}')
check("depth-limit-absent: normal response -> absent==True (finding fires)", depth_limit_appears_absent(depth_limit_absent) is True)

depth_limit_unrelated_error = _resp('{"errors": [{"message": "Cannot query field \\"foo\\" on type \\"Bar\\""}]}')
check(
    "depth-limit-absent: unrelated schema error still counts as absent==True",
    depth_limit_appears_absent(depth_limit_unrelated_error) is True,
)

no_usable_response = None
check("no response at all -> absent==False (no finding, not enough evidence)", depth_limit_appears_absent(no_usable_response) is False)

truncated_response = _resp('{"data": {}}', truncated=True)
check("truncated response -> absent==False (can't trust a truncated body)", depth_limit_appears_absent(truncated_response) is False)


print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
