"""
Manual/real execution test for app/cli/auth.py -- run directly, not
under pytest. Deliberately exercises only what CAN be run in this
sandbox: static/bearer resolution, CSRF "auto" scraping, login-request
building, and success-detection logic. The actual network call in
_perform_form_login() is NOT exercised here -- see
HANDOFF_cliB_auth.md for exactly why (no network, httpx not
installed) and what that means for verification confidence.

Run: python3 test_auth_manual.py
"""

from __future__ import annotations

import asyncio
import os
import tempfile
from pathlib import Path

from app.cli.auth import (
    AuthConfigError,
    AuthLoginError,
    AuthSession,
    build_login_request,
    check_login_success,
    extract_hidden_inputs,
    extract_session,
    load_auth_config,
    login_page_needed,
    resolve_auth,
    resolve_extra_fields,
)

PASS_COUNT = 0


def check(label: str, condition: bool) -> None:
    global PASS_COUNT
    status = "PASS" if condition else "FAIL"
    print(f"{status}: {label}")
    if not condition:
        raise AssertionError(label)
    PASS_COUNT += 1


def run(coro):
    return asyncio.run(coro)


def test_static_mode() -> None:
    print("\n--- static mode ---")
    config = {
        "auth": {
            "mode": "static",
            "headers": {"X-API-Key": "abc123"},
            "cookies": {"session": "sess-static-1"},
        }
    }
    session = run(resolve_auth(config))
    print(f"  resolved: {session}")
    check("static: headers pass through", session.headers == {"X-API-Key": "abc123"})
    check("static: cookies pass through", session.cookies == {"session": "sess-static-1"})

    empty_config = {"auth": {"mode": "static"}}
    try:
        run(resolve_auth(empty_config))
        check("static: empty config raises AuthConfigError", False)
    except AuthConfigError as exc:
        print(f"  correctly raised: {exc}")
        check("static: empty config raises AuthConfigError", True)


def test_bearer_mode() -> None:
    print("\n--- bearer mode ---")
    config = {"auth": {"mode": "bearer", "token": "tok-literal-1"}}
    session = run(resolve_auth(config))
    print(f"  resolved (literal token): {session}")
    check("bearer: literal token -> Authorization header", session.headers == {"Authorization": "Bearer tok-literal-1"})

    os.environ["TEST_VULNSCAN_TOKEN"] = "tok-from-env-1"
    try:
        config_env = {"auth": {"mode": "bearer", "token_env": "TEST_VULNSCAN_TOKEN"}}
        session_env = run(resolve_auth(config_env))
        print(f"  resolved (token_env): {session_env}")
        check("bearer: token_env -> Authorization header", session_env.headers == {"Authorization": "Bearer tok-from-env-1"})
    finally:
        del os.environ["TEST_VULNSCAN_TOKEN"]

    try:
        run(resolve_auth({"auth": {"mode": "bearer", "token_env": "TEST_VULNSCAN_TOKEN_UNSET"}}))
        check("bearer: unset token_env raises AuthConfigError", False)
    except AuthConfigError as exc:
        print(f"  correctly raised: {exc}")
        check("bearer: unset token_env raises AuthConfigError", True)

    try:
        run(resolve_auth({"auth": {"mode": "bearer", "token": "a", "token_env": "b"}}))
        check("bearer: both token and token_env raises AuthConfigError", False)
    except AuthConfigError as exc:
        print(f"  correctly raised: {exc}")
        check("bearer: both token and token_env raises AuthConfigError", True)


SAMPLE_LOGIN_PAGE_HTML = """
<html><body>
<form action="/login" method="post">
  <input type="text" name="email" value="">
  <input type="password" name="password" value="">
  <input type="hidden" name="csrf_token" value="csrf-abc-999">
  <input type="hidden" name="next" value="/dashboard">
</form>
</body></html>
"""


def test_csrf_scrape() -> None:
    print("\n--- CSRF 'auto' scrape ---")
    inputs = extract_hidden_inputs(SAMPLE_LOGIN_PAGE_HTML)
    print(f"  extracted inputs: {inputs}")
    check("scrape: found csrf_token", inputs.get("csrf_token") == "csrf-abc-999")
    check("scrape: found next", inputs.get("next") == "/dashboard")
    check("scrape: found email (empty value)", inputs.get("email") == "")

    resolved = resolve_extra_fields({"csrf_token": "auto", "next": "auto", "campaign": "spring2026"}, SAMPLE_LOGIN_PAGE_HTML)
    print(f"  resolved extra_fields: {resolved}")
    check("scrape: auto csrf_token resolved", resolved["csrf_token"] == "csrf-abc-999")
    check("scrape: auto next resolved", resolved["next"] == "/dashboard")
    check("scrape: literal field passed through unchanged", resolved["campaign"] == "spring2026")

    try:
        resolve_extra_fields({"missing_field": "auto"}, SAMPLE_LOGIN_PAGE_HTML)
        check("scrape: unmatched auto field raises AuthConfigError", False)
    except AuthConfigError as exc:
        print(f"  correctly raised: {exc}")
        check("scrape: unmatched auto field raises AuthConfigError", True)

    try:
        resolve_extra_fields({"csrf_token": "auto"}, None)
        check("scrape: auto field with no page HTML raises AuthConfigError", False)
    except AuthConfigError as exc:
        print(f"  correctly raised: {exc}")
        check("scrape: auto field with no page HTML raises AuthConfigError", True)


def test_build_login_request() -> None:
    print("\n--- build_login_request ---")
    os.environ["TEST_VULNSCAN_USER"] = "alice@example.com"
    os.environ["TEST_VULNSCAN_PASS"] = "hunter2"
    try:
        config = {
            "auth": {
                "mode": "form",
                "login_url": "https://target.example/login",
                "username_field": "email",
                "password_field": "password",
                "username_env": "TEST_VULNSCAN_USER",
                "password_env": "TEST_VULNSCAN_PASS",
                "extra_fields": {"csrf_token": "auto"},
            }
        }
        check("build_login_request: login_page_needed() True when 'auto' present", login_page_needed(config))

        request_spec = build_login_request(config, SAMPLE_LOGIN_PAGE_HTML)
        print(f"  request_spec: {request_spec}")
        check("build_login_request: method POST", request_spec["method"] == "POST")
        check("build_login_request: url matches login_url", request_spec["url"] == "https://target.example/login")
        check("build_login_request: username in data", request_spec["data"]["email"] == "alice@example.com")
        check("build_login_request: password in data", request_spec["data"]["password"] == "hunter2")
        check("build_login_request: scraped csrf_token in data", request_spec["data"]["csrf_token"] == "csrf-abc-999")

        # credentials never appear in the config dict itself, only pulled from env
        check("build_login_request: no plaintext password in config", "hunter2" not in str(config))
    finally:
        del os.environ["TEST_VULNSCAN_USER"]
        del os.environ["TEST_VULNSCAN_PASS"]

    # missing env vars -> AuthConfigError, not a crash
    try:
        bad_config = {
            "auth": {
                "mode": "form",
                "login_url": "https://target.example/login",
                "username_field": "email",
                "password_field": "password",
                "username_env": "TEST_VULNSCAN_USER_UNSET",
                "password_env": "TEST_VULNSCAN_PASS_UNSET",
            }
        }
        build_login_request(bad_config)
        check("build_login_request: unset username_env raises AuthConfigError", False)
    except AuthConfigError as exc:
        print(f"  correctly raised: {exc}")
        check("build_login_request: unset username_env raises AuthConfigError", True)


def test_success_detection() -> None:
    print("\n--- success detection (the false-positive trap) ---")

    config_status = {"auth": {"success_indicator": {"status_code": 200}}}

    # Real success: 200 + a session cookie set.
    real_success = {"status_code": 200, "cookies": {"session": "sess-real-1"}, "url": "https://target.example/dashboard"}
    ok, reason = check_login_success(config_status, real_success)
    print(f"  real success -> ok={ok}, reason={reason}")
    check("success: 200 + cookie set => success", ok is True)

    # The classic trap: form re-renders with 200, no new cookie.
    trap = {"status_code": 200, "cookies": {}, "url": "https://target.example/login"}
    ok, reason = check_login_success(config_status, trap)
    print(f"  re-rendered-login trap -> ok={ok}, reason={reason}")
    check("success: 200 but no cookie => correctly treated as FAILURE (trap caught)", ok is False)

    # Wrong status code entirely.
    wrong_status = {"status_code": 403, "cookies": {}, "url": "https://target.example/login"}
    ok, reason = check_login_success(config_status, wrong_status)
    check("success: wrong status_code => failure", ok is False)

    config_redirect = {"auth": {"success_indicator": {"redirect_url": "/dashboard"}}}
    ok, reason = check_login_success(config_redirect, {"status_code": 302, "cookies": {}, "url": "https://target.example/dashboard?welcome=1"})
    print(f"  redirect match -> ok={ok}, reason={reason}")
    check("success: redirect_url substring match => success", ok is True)

    ok, reason = check_login_success(config_redirect, {"status_code": 200, "cookies": {}, "url": "https://target.example/login"})
    check("success: redirect_url no match (still on /login) => failure", ok is False)

    config_cookie = {"auth": {"success_indicator": {"cookie_name": "session_id"}}}
    ok, reason = check_login_success(config_cookie, {"status_code": 200, "cookies": {"session_id": "xyz"}, "url": "..."})
    check("success: cookie_name present => success", ok is True)
    ok, reason = check_login_success(config_cookie, {"status_code": 200, "cookies": {"other": "xyz"}, "url": "..."})
    check("success: cookie_name absent => failure", ok is False)

    # No success_indicator at all -> config error, not a silent pass/fail
    try:
        check_login_success({"auth": {"success_indicator": {}}}, real_success)
        check("success: empty success_indicator raises AuthConfigError", False)
    except AuthConfigError as exc:
        print(f"  correctly raised: {exc}")
        check("success: empty success_indicator raises AuthConfigError", True)

    # extract_session ties it together: success -> AuthSession, failure -> AuthLoginError
    session = extract_session(config_status, real_success)
    check("extract_session: success -> AuthSession with cookies", session == AuthSession(headers={}, cookies={"session": "sess-real-1"}))

    try:
        extract_session(config_status, trap)
        check("extract_session: trap case raises AuthLoginError", False)
    except AuthLoginError as exc:
        print(f"  correctly raised: {exc}")
        check("extract_session: trap case raises AuthLoginError", True)


def test_load_auth_config() -> None:
    print("\n--- load_auth_config ---")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)

        valid_path = tmp / "valid.toml"
        valid_path.write_text(
            '[auth]\nmode = "bearer"\ntoken = "tok-from-file"\n'
        )
        config = load_auth_config(valid_path)
        print(f"  valid config loaded: {config}")
        check("load_auth_config: valid file parses correctly", config["auth"]["mode"] == "bearer")

        missing_path = tmp / "does_not_exist.toml"
        try:
            load_auth_config(missing_path)
            check("load_auth_config: missing file raises AuthConfigError", False)
        except AuthConfigError as exc:
            print(f"  correctly raised: {exc}")
            check("load_auth_config: missing file raises AuthConfigError", True)

        malformed_path = tmp / "malformed.toml"
        malformed_path.write_text('[auth\nmode = "bearer"\n')  # missing closing bracket
        try:
            load_auth_config(malformed_path)
            check("load_auth_config: malformed TOML raises AuthConfigError (not a raw traceback)", False)
        except AuthConfigError as exc:
            print(f"  correctly raised: {exc}")
            check("load_auth_config: malformed TOML raises AuthConfigError (not a raw traceback)", True)


def main() -> None:
    test_static_mode()
    test_bearer_mode()
    test_csrf_scrape()
    test_build_login_request()
    test_success_detection()
    test_load_auth_config()
    print(f"\nALL CHECKS PASSED ({PASS_COUNT} assertions)")


if __name__ == "__main__":
    main()
