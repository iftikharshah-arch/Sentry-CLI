"""
Structural regression test for the --auth-config / --rate-limit consumption
wiring (see HANDOFF_claude7_auth_rate_limit.md, HANDOFF_gatekeeper_phase2.md).

This is a SOURCE-LEVEL check, not a behavioral one: for each of the 17
HTTP-based scanners, it asserts the source calls `make_client(context)`
(not bare `make_client()`) and that every real `safe_get()`/`_safe_post()`
call site includes `context=context` (or `context=` bound to whatever the
local variable is named, for the handful of helper functions where the
parameter itself is literally named `context`).

It CANNOT prove the wiring is behaviorally correct -- a scanner could pass
every one of these string/AST checks while still passing context to the
wrong parameter, or make_client() could have a real bug in how it turns
context into httpx.AsyncClient(**kwargs) that no source-level check would
catch (see tests/unit/test_http_client_context.py for what direct
verification exists, and its own docstring for what's still unexecuted).
This test exists specifically to catch REGRESSION -- someone reverting or
half-reverting the wiring later -- not to substitute for real integration
testing against a live httpx client and a real authenticated-only fixture
endpoint (Tier 1 work, not yet done in any sandbox this task pack has run
in so far).

Uses Python's own `ast` module rather than regex, specifically to avoid the
false-pass/false-fail traps regex has on this kind of check (e.g. a
docstring or comment mentioning `safe_get()` in prose must not count as a
call site; a multi-line call with `context=context` on its own line must
still be detected). No import of the scanner modules themselves is
attempted -- they import httpx at module level and this sandbox is Tier 2.
"""

import ast
from pathlib import Path

try:
    import pytest
except ImportError:  # Tier 2 sandbox -- pytest itself isn't installed either.
    pytest = None

SCANNERS_DIR = Path(__file__).resolve().parents[2] / "app" / "engine" / "scanners"

# Every HTTP-based scanner that should now consume `context` for auth
# and/or rate-limiting. idor_scanner.py is intentionally NOT here for the
# make_client-must-pass-context check (see TestIdorScannerException below)
# but IS included in the safe_get-must-pass-context check, since
# --rate-limit still applies there.
HTTP_SCANNERS = [
    "api_security_scanner.py",
    "command_injection_scanner.py",
    "csrf_scanner.py",
    "directory_scanner.py",
    "header_scanner.py",
    "http_method_scanner.py",
    "insecure_deserialization_scanner.py",
    "open_redirect_scanner.py",
    "robots_scanner.py",
    "security_header_scanner.py",
    "sensitive_file_scanner.py",
    "sqli_scanner.py",
    "ssrf_scanner.py",
    "ssti_scanner.py",
    "technology_scanner.py",
    "xss_scanner.py",
    "xxe_scanner.py",
]

# Confirmed by direct source read: these 5 scanners use raw sockets/dnspython
# rather than app.engine.scanners.http_client, so the wiring in this task
# does not apply to them (see HANDOFF_claude7_auth_rate_limit.md's "Flagged
# out-of-scope items"). Asserted here so a future change silently adding
# http_client usage to one of these doesn't slip past unnoticed without also
# being wired up.
NON_HTTP_SCANNERS = [
    "port_scanner.py",
    "dns_scanner.py",
    "service_scanner.py",
    "tls_scanner.py",
    "email_security_scanner.py",
]


def _parse(filename: str) -> ast.Module:
    source = (SCANNERS_DIR / filename).read_text()
    return ast.parse(source, filename=filename)


def _find_calls(tree: ast.Module, func_names: set[str]) -> list[ast.Call]:
    calls = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = None
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                name = node.func.attr
            if name in func_names:
                calls.append(node)
    return calls


def _call_has_context_kwarg(call: ast.Call) -> bool:
    return any(kw.arg == "context" for kw in call.keywords)


def _parametrize(argname, values):
    if pytest is not None:
        return pytest.mark.parametrize(argname, values)
    def _noop(func):
        return func
    return _noop


class TestMakeClientContextWiring:
    @_parametrize("filename", HTTP_SCANNERS)
    def test_make_client_called_with_context(self, filename):
        tree = _parse(filename)
        calls = _find_calls(tree, {"make_client"})
        assert calls, f"{filename}: expected at least one make_client(...) call"
        for call in calls:
            assert call.args or call.keywords, (
                f"{filename}: found a bare make_client() call -- every HTTP scanner "
                f"except idor_scanner.py should pass context so --auth-config/"
                f"--rate-limit apply"
            )

    def test_idor_scanner_deliberately_calls_make_client_with_no_context(self):
        """The one documented exception: idor_scanner.py's whole methodology
        depends on anonymous requests, so make_client() must stay bare there
        (no auth headers/cookies applied) even though every other scanner
        now passes context. See idor_scanner.py's own comment at the call
        site and make_client()'s docstring for the full reasoning."""
        tree = _parse("idor_scanner.py")
        calls = _find_calls(tree, {"make_client"})
        assert calls, "idor_scanner.py: expected a make_client(...) call"
        assert len(calls) == 1, "idor_scanner.py: expected exactly one make_client call"
        call = calls[0]
        assert not call.args and not call.keywords, (
            "idor_scanner.py: make_client() should be called with NO arguments "
            "(deliberately no auth applied) -- if this now fails, either the "
            "exception was removed on purpose (update this test) or auth was "
            "accidentally wired into the anonymous-probe module"
        )


class TestSafeGetAndPostContextWiring:
    @_parametrize("filename", [f for f in HTTP_SCANNERS if f != "http_method_scanner.py"])
    def test_every_safe_get_or_safe_post_call_passes_context(self, filename):
        tree = _parse(filename)
        calls = _find_calls(tree, {"safe_get", "_safe_post"})
        assert calls, f"{filename}: expected at least one safe_get/_safe_post call"
        missing = [
            f"line {call.lineno}"
            for call in calls
            if not _call_has_context_kwarg(call)
        ]
        assert not missing, (
            f"{filename}: safe_get/_safe_post call(s) at {missing} do not pass "
            f"context=... -- --rate-limit (and, except for idor_scanner.py, "
            f"--auth-config) would silently not apply to that request"
        )

    def test_http_method_scanner_calls_throttle_directly(self):
        """http_method_scanner.py doesn't use safe_get (it needs the raw
        OPTIONS/TRACE verbs, which safe_get doesn't support), so it must
        call throttle(context) directly at each of its two raw
        client.request(...) call sites instead."""
        tree = _parse("http_method_scanner.py")
        calls = _find_calls(tree, {"throttle"})
        assert len(calls) >= 2, (
            f"http_method_scanner.py: expected >= 2 throttle(context) calls "
            f"(before OPTIONS and before TRACE), found {len(calls)}"
        )
        for call in calls:
            assert call.args and isinstance(call.args[0], ast.Name) and call.args[0].id == "context", (
                "http_method_scanner.py: throttle(...) should be called with "
                "the context variable as its positional argument"
            )


class TestNonHttpScannersUnaffected:
    @_parametrize("filename", NON_HTTP_SCANNERS)
    def test_no_http_client_usage(self, filename):
        source = (SCANNERS_DIR / filename).read_text()
        assert "http_client" not in source, (
            f"{filename}: now references http_client -- if this scanner has "
            f"gained real HTTP request code, it should also be wired for "
            f"--auth-config/--rate-limit and moved into HTTP_SCANNERS above, "
            f"not silently left out"
        )


if __name__ == "__main__":
    # Standalone runner -- pytest isn't installed in this sandbox (Tier 2).
    # Mirrors HANDOFF_claude7_auth_rate_limit.md's own approach for the
    # identical constraint.
    failures = []
    passed = 0

    for filename in HTTP_SCANNERS:
        tree = _parse(filename)
        calls = _find_calls(tree, {"make_client"})
        if not calls:
            failures.append(f"{filename}: no make_client() call found")
            continue
        if all(call.args or call.keywords for call in calls):
            passed += 1
            print(f"PASS make_client(context) wired: {filename}")
        else:
            failures.append(f"{filename}: bare make_client() call found")

    # idor_scanner.py exception
    tree = _parse("idor_scanner.py")
    calls = _find_calls(tree, {"make_client"})
    if len(calls) == 1 and not calls[0].args and not calls[0].keywords:
        passed += 1
        print("PASS idor_scanner.py make_client() deliberately bare (anonymous-only design)")
    else:
        failures.append("idor_scanner.py: make_client() exception check failed")

    for filename in HTTP_SCANNERS:
        if filename == "http_method_scanner.py":
            continue  # checked separately below via throttle(), not safe_get
        tree = _parse(filename)
        calls = _find_calls(tree, {"safe_get", "_safe_post"})
        if not calls:
            failures.append(f"{filename}: no safe_get/_safe_post call found")
            continue
        missing = [c.lineno for c in calls if not _call_has_context_kwarg(c)]
        if missing:
            failures.append(f"{filename}: safe_get/_safe_post missing context= at lines {missing}")
        else:
            passed += 1
            print(f"PASS safe_get/_safe_post context= wired ({len(calls)} call site(s)): {filename}")

    tree = _parse("http_method_scanner.py")
    throttle_calls = _find_calls(tree, {"throttle"})
    if len(throttle_calls) >= 2:
        passed += 1
        print(f"PASS http_method_scanner.py throttle(context) wired ({len(throttle_calls)} call site(s))")
    else:
        failures.append(f"http_method_scanner.py: expected >=2 throttle() calls, found {len(throttle_calls)}")

    for filename in NON_HTTP_SCANNERS:
        source = (SCANNERS_DIR / filename).read_text()
        if "http_client" in source:
            failures.append(f"{filename}: unexpectedly references http_client now")
        else:
            passed += 1
            print(f"PASS confirmed no http_client usage (out of scope, as expected): {filename}")

    print(f"\n{passed} checks passed, {len(failures)} failed")
    if failures:
        for f in failures:
            print(f"FAIL: {f}")
        raise SystemExit(1)
    print("ALL STRUCTURAL CHECKS PASS")
