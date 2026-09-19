"""
Compact synthetic test for session_security_scanner.py -- 5-10 sharp
assertions against synthetic data, per ROUND4 EFFICIENCY RULES (no
live network, no full pytest suite, not wired into tests/).

NOT VERIFIED note: this sandbox has no network access, so httpx and
pydantic (a transitive import via app.config.settings) could not be
installed (one `pip install` attempt was made and failed with "no
matching distribution found", per EFFICIENCY RULE 5). This script
therefore stubs those modules in sys.modules so the REAL
session_security_scanner.py file can still be imported unmodified and
its pure logic (check_fixation, check_sequential, check_shared_affix,
check_short_tokens) executed for real -- not just reasoned through.
The HTTP-plumbing parts of the module (safe_get/make_client/
_safe_post_form/_find_login_form_action) are NOT exercised here; they
were only statically reviewed against the existing http_client.py /
csrf_scanner.py conventions.
"""

import sys
import types

# --- stub external/heavy deps this module imports at module level ---
httpx_stub = types.ModuleType("httpx")


class _FakeAsyncClient:
    pass


class _FakeHTTPError(Exception):
    pass


httpx_stub.AsyncClient = _FakeAsyncClient
httpx_stub.TimeoutException = _FakeHTTPError
httpx_stub.TransportError = _FakeHTTPError
httpx_stub.HTTPError = _FakeHTTPError
sys.modules["httpx"] = httpx_stub

settings_stub = types.ModuleType("app.config.settings")
settings_stub.get_settings = lambda: types.SimpleNamespace(
    SCANNER_HTTP_TIMEOUT_SECONDS=5, SCANNER_HTTP_MAX_RESPONSE_BYTES=1_000_000
)
sys.modules["app.config.settings"] = settings_stub

base_stub = types.ModuleType("app.engine.scanners.base")


class _FindingCandidate:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class _ModuleResult:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class _ModuleStatus:
    SUCCESS = "success"
    FAILURE = "failure"


class _ScanContext:
    pass


class _ScannerModule:
    pass


base_stub.FindingCandidate = _FindingCandidate
base_stub.ModuleResult = _ModuleResult
base_stub.ModuleStatus = _ModuleStatus
base_stub.ScanContext = _ScanContext
base_stub.ScannerModule = _ScannerModule
sys.modules["app.engine.scanners.base"] = base_stub

http_client_stub = types.ModuleType("app.engine.scanners.http_client")


class _CappedResponse:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


async def _safe_get(*args, **kwargs):
    return None


async def _determine_base_url(*args, **kwargs):
    return "https://example.invalid"


def _make_client(*args, **kwargs):
    return _FakeAsyncClient()


async def _throttle(*args, **kwargs):
    return None


http_client_stub.CappedResponse = _CappedResponse
http_client_stub.determine_base_url = _determine_base_url
http_client_stub.make_client = _make_client
http_client_stub.safe_get = _safe_get
http_client_stub.throttle = _throttle
sys.modules["app.engine.scanners.http_client"] = http_client_stub

target_validation_stub = types.ModuleType("app.engine.security.target_validation")


async def _revalidate_before_connect(*args, **kwargs):
    return None


target_validation_stub.revalidate_before_connect = _revalidate_before_connect
sys.modules["app.engine.security.target_validation"] = target_validation_stub

# --- now import the REAL module under test ---
from app.engine.scanners.session_security_scanner import (  # noqa: E402
    _extract_session_cookie,
    check_fixation,
    check_sequential,
    check_shared_affix,
    check_short_tokens,
)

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


# --- Fixation ---
check("fixation: identical values -> susceptible", check_fixation("abc123", "abc123") is True)
check("fixation: different values -> not susceptible", check_fixation("abc123", "xyz999") is False)
check("fixation: missing pre/post value -> not susceptible", check_fixation(None, "abc123") is False)

# --- Predictability: sequential integers (HIGH case) ---
check(
    "sequential: strictly incrementing integers detected",
    check_sequential(["1001", "1002", "1003", "1004"]) is True,
)
check(
    "sequential: properly randomized values NOT flagged as sequential",
    check_sequential(["a91f3c2b9e114abf", "77bd0e5f9c8a41d2", "1029ef3aa7c94b10", "f4a0d8b213e94c77"])
    is False,
)
check("sequential: non-numeric values NOT flagged", check_sequential(["sess_a1", "sess_b2"]) is False)

# --- Predictability: shared affix (MEDIUM heuristic case) ---
check(
    "shared_affix: common prefix detected",
    check_shared_affix(["USRSESS-0001", "USRSESS-0002", "USRSESS-0003"]) == "USRSESS-000",
)
check(
    "shared_affix: high-entropy random values -> no shared affix",
    check_shared_affix(["a91f3c2b9e114abf", "77bd0e5f9c8a41d2", "1029ef3aa7c94b10"]) is None,
)

# --- Predictability: short/low-entropy tokens ---
check("short_tokens: all under threshold -> flagged", check_short_tokens(["abc123", "def456", "ghi789"]) is True)
check(
    "short_tokens: high-entropy 32+ char values -> not flagged",
    check_short_tokens(["a91f3c2b9e114abf9922ee11ffab5566"]) is False,
)

# --- Session cookie extraction (name/value parse + marker match) ---
check(
    "extract_session_cookie: matches a 'session' marker in cookie name",
    _extract_session_cookie({"set-cookie": "PHPSESSID=abc123; Path=/; HttpOnly"}) == ("PHPSESSID", "abc123"),
)
check(
    "extract_session_cookie: non-session cookie name -> None",
    _extract_session_cookie({"set-cookie": "theme=dark; Path=/"}) is None,
)
check(
    "extract_session_cookie: no set-cookie header -> None",
    _extract_session_cookie({}) is None,
)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
