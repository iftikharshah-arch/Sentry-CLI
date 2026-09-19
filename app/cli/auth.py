"""
Authentication support for `scan` -- static headers/cookies, a bearer
token, or full form-login automation that POSTs credentials to a
login endpoint and captures the resulting session for reuse on every
subsequent request made during the scan.

The resulting `AuthSession` is threaded onto `ScanContext`; the shared
HTTP client applies it to scanner requests. The intentionally anonymous
IDOR methodology is the documented exception. Round 5 also accepts
validated basic, static-header, and static-cookie modes.

Design note on testability: the form-login path imports httpx locally,
keeping static modes usable in minimal/offline environments. Everything
else -- config validation, the CSRF "auto" scrape,
building the login POST's body, and interpreting a login response into
an AuthSession or a login failure -- is pure, stdlib-only, and
independently testable without httpx ever being imported.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

VALID_MODES = ("static", "bearer", "form")  # original compatibility modes


class AuthConfigError(Exception):
    """Raised for a malformed, incomplete, or unsupported auth config."""


class AuthLoginError(Exception):
    """Raised when a form-mode login could not be confirmed as successful."""


@dataclass
class AuthSession:
    """Headers/cookies to attach to every subsequent request in the scan."""

    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# loading the auth config file
# ---------------------------------------------------------------------------
#
# Chosen over inline CLI flags (e.g. --auth-header, --auth-token) for
# the same reason app/cli/config.py chose a file over flags: form-mode
# auth has enough structure (login_url, field names, extra_fields,
# success_indicator) that cramming it into flags would mean either a
# handful of narrow single-purpose flags that don't cover form mode at
# all, or one flag holding a JSON blob -- worse ergonomics than a TOML
# file for something a user sets up once per target and reuses. Uses
# the same stdlib `tomllib` app/cli/config.py already uses -- no new
# dependency.
#
# Unlike app/cli/config.py's load_config() (silently returns {} when
# the file is missing, since that config is optional-by-default), a
# missing --auth-config path is a hard error here: the user explicitly
# asked to authenticate, so silently scanning unauthenticated instead
# would be the same "false sense of coverage" problem
# check_login_success() guards against below, just at the file-loading
# level instead of the login-response level.


def load_auth_config(path: Path) -> dict:
    """Load and parse a TOML auth config file. Raises AuthConfigError
    (not a raw traceback) if the file is missing or malformed."""
    if not path.exists():
        raise AuthConfigError(
            f"auth config file not found: {path} "
            "(an explicit --auth-config path was given, so this is treated as an error "
            "rather than silently scanning unauthenticated)"
        )
    try:
        with path.open("rb") as f:
            return tomllib.load(f)
    except tomllib.TOMLDecodeError as exc:
        raise AuthConfigError(f"malformed TOML in auth config file {path}: {exc}") from exc


# ---------------------------------------------------------------------------
# static / bearer -- pure config transformation, no I/O
# ---------------------------------------------------------------------------


def _resolve_static(config: dict) -> AuthSession:
    auth = config.get("auth", {}) or {}
    headers = dict(auth.get("headers") or {})
    cookies = dict(auth.get("cookies") or {})
    if not headers and not cookies:
        raise AuthConfigError("auth mode 'static' requires at least one of 'headers' or 'cookies'")
    return AuthSession(headers=headers, cookies=cookies)


def _resolve_bearer(config: dict) -> AuthSession:
    auth = config.get("auth", {}) or {}
    token = auth.get("token")
    token_env = auth.get("token_env")

    if token and token_env:
        raise AuthConfigError("auth mode 'bearer': specify only one of 'token' or 'token_env', not both")

    if token_env:
        token = os.environ.get(token_env)
        if not token:
            raise AuthConfigError(
                f"auth mode 'bearer': environment variable '{token_env}' (token_env) is not set"
            )
    elif not token:
        raise AuthConfigError("auth mode 'bearer' requires 'token' or 'token_env'")

    return AuthSession(headers={"Authorization": f"Bearer {token}"})


# ---------------------------------------------------------------------------
# form -- CSRF "auto" scrape (stdlib html.parser, not regex)
# ---------------------------------------------------------------------------


class _InputTagCollector(HTMLParser):
    """Collects every <input name="..." value="..."> pair on a page.

    Deliberately not scoped to a specific <form> -- login pages
    generally have exactly one meaningful form, and scoping precisely
    to "the login form" would require guessing which <form> that is
    (by action URL matching login_url, by presence of a password
    field, etc.), which is its own source of fragility. Collecting all
    inputs page-wide and matching by field *name* (which the caller
    already knows, since it's a key in `extra_fields`) is simpler and
    just as reliable for the common case of one login form per page.
    A page with multiple same-named inputs across multiple forms would
    be genuinely ambiguous for either approach -- documented as a
    known limitation.
    """

    def __init__(self) -> None:
        super().__init__()
        self.inputs: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "input":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        name = attr_map.get("name")
        if name:
            # Last-wins on duplicate names -- matches how a browser's
            # own form submission would behave for a form with a
            # single occurrence of that field; duplicates are already
            # an edge case outside this scraper's job to resolve.
            self.inputs[name] = attr_map.get("value", "")


def extract_hidden_inputs(html_text: str) -> dict[str, str]:
    """Return {input name: input value} for every <input> tag found.

    Not filtered to type="hidden" specifically -- CSRF tokens are
    conventionally hidden inputs, but some sites put them in a
    non-hidden input or a <meta> tag instead; scoping this to
    type="hidden" only would silently fail on those sites without
    the caller ever knowing why. Filtering by *name* (the field the
    config already names) at the call site is the more reliable axis.
    """
    parser = _InputTagCollector()
    parser.feed(html_text)
    return parser.inputs


def resolve_extra_fields(extra_fields: dict[str, str], login_page_html: str | None) -> dict[str, str]:
    """Resolve an `extra_fields` config block, expanding any "auto" value
    by scraping `login_page_html` for an <input> with that same name.

    Raises AuthConfigError if a field is "auto" but no login page HTML
    was fetched, or if no matching input name was found on the page.
    """
    resolved: dict[str, str] = {}
    scraped: dict[str, str] | None = None

    for field_name, configured_value in (extra_fields or {}).items():
        if configured_value != "auto":
            resolved[field_name] = configured_value
            continue

        if login_page_html is None:
            raise AuthConfigError(
                f"extra_fields['{field_name}'] = 'auto' requires fetching the login page first, "
                "but no login page HTML was provided"
            )

        if scraped is None:
            scraped = extract_hidden_inputs(login_page_html)

        if field_name not in scraped:
            raise AuthConfigError(
                f"extra_fields['{field_name}'] = 'auto' but no <input name=\"{field_name}\"> "
                "was found on the login page"
            )
        resolved[field_name] = scraped[field_name]

    return resolved


def build_login_request(config: dict, login_page_html: str | None = None) -> dict[str, Any]:
    """Pure: build the login POST's method/url/data/headers as a plain
    dict, from config + (if any extra_fields need it) the login page's
    HTML. Does no I/O itself -- the caller is responsible for fetching
    `login_page_html` (if needed) and actually sending this request.
    """
    auth = config.get("auth", {}) or {}

    login_url = auth.get("login_url")
    if not login_url:
        raise AuthConfigError("auth mode 'form' requires 'login_url'")

    username_field = auth.get("username_field")
    password_field = auth.get("password_field")
    if not username_field or not password_field:
        raise AuthConfigError("auth mode 'form' requires 'username_field' and 'password_field'")

    username_env = auth.get("username_env")
    password_env = auth.get("password_env")
    if not username_env or not password_env:
        raise AuthConfigError(
            "auth mode 'form' requires 'username_env' and 'password_env' "
            "(credentials are read from the environment, never stored in the config file)"
        )

    username = os.environ.get(username_env)
    password = os.environ.get(password_env)
    if username is None:
        raise AuthConfigError(f"auth mode 'form': environment variable '{username_env}' (username_env) is not set")
    if password is None:
        raise AuthConfigError(f"auth mode 'form': environment variable '{password_env}' (password_env) is not set")

    extra_fields = resolve_extra_fields(auth.get("extra_fields") or {}, login_page_html)

    data = {username_field: username, password_field: password, **extra_fields}

    return {
        "method": "POST",
        "url": login_url,
        "data": data,
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
    }


def login_page_needed(config: dict) -> bool:
    """True if resolving this config's extra_fields requires first
    fetching the login page (i.e. at least one field is "auto")."""
    auth = config.get("auth", {}) or {}
    extra_fields = auth.get("extra_fields") or {}
    return any(v == "auto" for v in extra_fields.values())


# ---------------------------------------------------------------------------
# form -- success detection (the "classic false-positive trap")
# ---------------------------------------------------------------------------
#
# A login form that fails silently (wrong password) very often still
# responds 200 OK -- it just re-renders the same login page with an
# inline error message. Treating "got a 200" alone as "logged in" is
# the single most common way an auth-aware scanner ends up silently
# scanning as an anonymous/logged-out user while believing it's
# authenticated, which is worse than not supporting auth at all (it
# produces a false sense of coverage). To guard against that:
#
#   - success_indicator.status_code: matched AND at least one cookie
#     must have been set in the response. A re-rendered login page
#     essentially never sets a fresh session cookie; a real login
#     almost always does. This is a deliberate strengthening beyond
#     the literal config value -- documented here and in the handoff,
#     not a silent assumption.
#   - success_indicator.redirect_url: the response's final URL (after
#     following redirects) must match. A re-rendered login form
#     doesn't redirect anywhere, so this is a strong signal on its own.
#   - success_indicator.cookie_name: that specific cookie must be
#     present in the response. Strongest signal of the three when the
#     target's session cookie name is known in advance.


def check_login_success(config: dict, response_data: dict) -> tuple[bool, str]:
    """Pure: given the login POST's response as a plain dict
    ({"status_code", "headers", "cookies", "url", "text"}), decide
    whether the login succeeded. Returns (success, reason) -- reason
    is a human-readable explanation either way, useful for
    AuthLoginError's message on failure.
    """
    auth = config.get("auth", {}) or {}
    indicator = auth.get("success_indicator") or {}
    cookies = response_data.get("cookies") or {}

    if "status_code" in indicator:
        expected = indicator["status_code"]
        actual = response_data.get("status_code")
        if actual != expected:
            return False, f"status_code {actual} != expected {expected}"
        if not cookies:
            return False, (
                f"status_code matched ({actual}) but no cookies were set in the response -- "
                "this is the classic 'login form re-rendered with a 200' false-positive case, "
                "treating as a failed login rather than a false success"
            )
        return True, f"status_code {actual} matched and a session cookie was set"

    if "redirect_url" in indicator:
        expected = indicator["redirect_url"]
        actual = response_data.get("url", "")
        if expected not in actual:
            return False, f"final URL '{actual}' does not contain expected redirect_url '{expected}'"
        return True, f"final URL '{actual}' matched expected redirect_url '{expected}'"

    if "cookie_name" in indicator:
        expected = indicator["cookie_name"]
        if expected not in cookies:
            return False, f"expected cookie '{expected}' was not present in the response"
        return True, f"expected cookie '{expected}' was present"

    raise AuthConfigError(
        "auth mode 'form' requires success_indicator with one of: "
        "status_code, redirect_url, cookie_name"
    )


def extract_session(config: dict, response_data: dict) -> AuthSession:
    """Pure: turn a login response dict into an AuthSession, or raise
    AuthLoginError if check_login_success() says the login failed.
    """
    success, reason = check_login_success(config, response_data)
    if not success:
        raise AuthLoginError(f"form login could not be confirmed as successful: {reason}")

    cookies = dict(response_data.get("cookies") or {})
    return AuthSession(headers={}, cookies=cookies)


# ---------------------------------------------------------------------------
# public entry point
# ---------------------------------------------------------------------------


async def resolve_auth(config: dict) -> AuthSession:
    """Resolve an auth config block into an AuthSession.

    'static'/'bearer' do no I/O. 'form' performs the actual login POST
    (and, if needed, a preceding GET of the login page for CSRF
    scraping) using httpx, imported locally inside
    `_perform_form_login` specifically so this module stays importable
    in environments without httpx installed.
    """
    auth = config.get("auth", {}) or {}
    mode = auth.get("mode")

    # Preserve the original runtime modes while accepting the stricter Round 5
    # normalized modes through the same transport contract.
    if mode == "static":
        return _resolve_static(config)
    if mode == "bearer":
        return _resolve_bearer(config)
    if mode == "form":
        # Validate before any login request; errors are already redacted by
        # auth_config's contract.
        from app.cli.auth_config import parse_auth_config

        validation = parse_auth_config(config)
        if not validation.is_valid:
            raise AuthConfigError("; ".join(validation.errors))
        return await _perform_form_login(config)

    if mode in {"basic", "static_headers", "static_cookies"}:
        from app.cli.auth_config import NormalizedAuth, parse_auth_config

        validation = parse_auth_config(config)
        if not validation.is_valid:
            raise AuthConfigError("; ".join(validation.errors))
        normalized = validation.normalized
        if not isinstance(normalized, NormalizedAuth):
            raise AuthConfigError(f"auth mode {mode!r} did not produce a transport session")
        return AuthSession(headers=dict(normalized.headers), cookies=dict(normalized.cookies))

    supported = (*VALID_MODES, "basic", "static_headers", "static_cookies")
    raise AuthConfigError(f"auth.mode must be one of {supported}, got {mode!r}")


async def _perform_form_login(config: dict) -> AuthSession:
    """Executes the real network calls for mode='form'. NOT exercised
    in this sandbox (no network, httpx not installed) -- see
    HANDOFF_cliB_auth.md for exactly what was and wasn't tested. All
    the logic that can be meaningfully unit-tested without a live
    server (request building, CSRF scraping, success detection) lives
    in the pure functions above and is imported/called here, not
    duplicated.
    """
    import httpx  # local import -- see module docstring

    auth = config.get("auth", {}) or {}
    login_page_html = None

    async with httpx.AsyncClient() as client:
        if login_page_needed(config):
            page_response = await client.get(auth["login_url"])
            login_page_html = page_response.text

        request_spec = build_login_request(config, login_page_html)
        response = await client.post(
            request_spec["url"],
            data=request_spec["data"],
            headers=request_spec["headers"],
        )

        response_data = {
            "status_code": response.status_code,
            "headers": dict(response.headers),
            "cookies": dict(response.cookies),
            "url": str(response.url),
            "text": response.text,
        }

    return extract_session(config, response_data)
