"""
Standalone, executable verification script for Prompt 5
(credentials.py + default_credential_scanner.py's pure logic).

Deliberately NOT wired into tests/ (EFFICIENCY RULES rule 2: "a
compact test script, not a full pytest suite ... do not wire your
test into tests/ unless explicitly told"). Uses plain asyncio +
assert, no pytest/httpx -- this sandbox has neither installed (see
HANDOFF_cliD_default_credentials.md), so this script only exercises
the parts of this prompt's logic that don't need either: exactly the
functions the module docstring's TESTABILITY note calls out as pure.

Run: python3 verify_prompt5_default_credentials.py
"""

import asyncio

from app.engine.scanners.credentials import common_credential_pairs
from app.engine.scanners.default_credential_scanner import (
    _attempt_credentials,
    _categorize_pair,
    _extract_login_form,
    _login_attempt_succeeded,
)

passed = 0


def check(label: str, condition: bool) -> None:
    global passed
    assert condition, f"FAILED: {label}"
    passed += 1
    print(f"ok: {label}")


# --- credentials.py -----------------------------------------------------

general = common_credential_pairs()
check("general list is non-empty and small (<=15 pairs)", 0 < len(general) <= 15)
check("general list contains admin/admin", ("admin", "admin") in general)
check("general list does not prioritize anonymous/anonymous", general[0] != ("anonymous", "anonymous"))

ftp = common_credential_pairs(service="ftp")
check("ftp list prioritizes anonymous/anonymous first", ftp[0] == ("anonymous", "anonymous"))
check("ftp list still contains the general pairs too", ("admin", "admin") in ftp)
check("service=None returns the same as the general list", common_credential_pairs(None) == general)
check("unknown service falls back to the general list", common_credential_pairs(service="totally-unknown") == general)

# --- _categorize_pair -----------------------------------------------------

check("blank password categorized correctly", _categorize_pair("admin", "") == "blank-password default")
check("matching username/password categorized correctly", _categorize_pair("root", "root") == "matching username/password default")
check("root-only default categorized correctly", _categorize_pair("root", "toor") == "root default")
check("admin-family categorized correctly", _categorize_pair("admin", "hunter2") == "admin-family default")
check("generic fallback categorized correctly", _categorize_pair("bob", "hunter2") == "generic default credential pair")
# Hygiene check: the category string must never leak the actual password.
check("category text never contains the literal password", "hunter2" not in _categorize_pair("bob", "hunter2"))

# --- _extract_login_form (real HTML parsing, stdlib html.parser only) ------

_LOGIN_HTML = (
    '<html><body><form method="POST" action="/do_login">'
    '<input type="hidden" name="csrf_token" value="abc123">'
    '<input type="text" name="username">'
    '<input type="password" name="password">'
    "</form></body></html>"
)
form = _extract_login_form("https://target.example/login", _LOGIN_HTML)
check("login form with password field is discovered", form is not None)
check("username field detected correctly", form.username_field == "username")
check("password field detected correctly", form.password_field == "password")
check("action URL resolved relative to page URL", form.action_url == "https://target.example/do_login")
check("CSRF token captured for verbatim replay", form.other_fields.get("csrf_token") == "abc123")
check("username/password fields excluded from other_fields", "username" not in form.other_fields and "password" not in form.other_fields)

_NO_PASSWORD_HTML = '<html><body><form method="POST" action="/search"><input type="text" name="q"></form></body></html>'
check("a POST form with no password field is not treated as a login form", _extract_login_form("https://target.example/", _NO_PASSWORD_HTML) is None)

_GET_LOGIN_HTML = '<html><body><form method="GET" action="/login"><input type="text" name="u"><input type="password" name="p"></form></body></html>'
check("a GET-method form is never treated as a login form", _extract_login_form("https://target.example/", _GET_LOGIN_HTML) is None)

# --- _login_attempt_succeeded (pure heuristic, plain dicts) ----------------

baseline_cookies = {"sessionid": "abc111"}
baseline_url = "https://target.example/login"

rejected = {"status_code": 200, "cookies": {"sessionid": "abc111"}, "url": baseline_url}
success_via_redirect = {"status_code": 302, "cookies": {"sessionid": "abc111"}, "url": "https://target.example/dashboard"}
success_via_cookie = {"status_code": 200, "cookies": {"sessionid": "zzz999"}, "url": baseline_url}
redirect_back_to_login_with_error = {"status_code": 302, "cookies": {"sessionid": "abc111"}, "url": "https://target.example/login?error=1"}
hard_rejection = {"status_code": 401, "cookies": {"sessionid": "zzz999"}, "url": baseline_url}

ok, _ = _login_attempt_succeeded(baseline_cookies, baseline_url, rejected)
check("identical status/url/cookies is correctly NOT a success (the classic re-render trap)", ok is False)

ok, _ = _login_attempt_succeeded(baseline_cookies, baseline_url, success_via_redirect)
check("redirect away from the login page to a non-login URL is a success", ok is True)

ok, _ = _login_attempt_succeeded(baseline_cookies, baseline_url, success_via_cookie)
check("a changed session cookie with no redirect is still a success", ok is True)

ok, _ = _login_attempt_succeeded(baseline_cookies, baseline_url, redirect_back_to_login_with_error)
check("a redirect back to a login/error URL is correctly NOT a success", ok is False)

ok, _ = _login_attempt_succeeded(baseline_cookies, baseline_url, hard_rejection)
check("a 401 is never a success even with a changed cookie present", ok is False)


# --- _attempt_credentials: cap enforcement + stop-on-first-success --------


async def _run_loop_tests() -> None:
    pairs = [("admin", "admin"), ("admin", "password"), ("root", "root"), ("root", "toor"), ("admin", "12345"), ("admin", "letmein"), ("admin", "changeme")]

    # Case 1: every attempt fails -- loop must stop at the cap, not run
    # through the whole (longer) pairs list.
    calls = []

    async def always_fail(u, p):
        calls.append((u, p))
        return False, "rejected", {}

    log, evidence = await _attempt_credentials(pairs, cap=6, attempt_fn=always_fail)
    check("cap of 6 is enforced: exactly 6 attempts made, not len(pairs)=7", len(calls) == 6)
    check("no success recorded when every attempt fails", evidence is None)
    check("attempts_log has exactly one entry per attempt made", len(log) == 6)

    # Case 2: the 3rd pair succeeds -- loop must stop immediately, never
    # trying pair 4, 5, 6.
    calls2 = []

    async def succeeds_on_third(u, p):
        calls2.append((u, p))
        if len(calls2) == 3:
            return True, "new cookie observed", {"response_status": 302}
        return False, "rejected", {}

    log2, evidence2 = await _attempt_credentials(pairs, cap=6, attempt_fn=succeeds_on_third)
    check("stops immediately after the 3rd (successful) attempt: exactly 3 calls made", len(calls2) == 3)
    check("does not continue to remaining pairs after success", (pairs[3], pairs[4], pairs[5]) not in [(c,) for c in calls2])
    check("success evidence carries the exact winning pair", evidence2 is not None and evidence2["username"] == "root" and evidence2["password"] == "root")
    check("attempts_log length matches the 3 calls actually made, not the cap", len(log2) == 3)


asyncio.run(_run_loop_tests())

print(f"\n{passed} assertions passed.")
