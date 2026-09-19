"""
Isolated scan-target authentication config parser/validator.

SCOPE -- read this before wiring anything in. This module PARSES and
VALIDATES scan-target auth configuration for five distinct kinds --
bearer token, HTTP Basic, static headers, static cookies, and
form-login *configuration* -- and produces normalized, ready-to-apply
data (header/cookie dicts, or a validated form-login spec). It
deliberately does NOT:

- Perform any outbound network call, of any kind. No login POST, no
  login-page GET for CSRF "auto" scraping. A form-login config whose
  `extra_fields` includes an "auto" value is still validated as
  structurally correct; the unresolved field names are surfaced on
  the normalized result (`NormalizedFormLogin.unresolved_auto_fields`)
  for whichever transport layer eventually fetches the login page and
  resolves them at request time.
- Touch app/cli/ in any way. No TOML loading, no click/typer command,
  no dependency on anything under that package. Callers own getting a
  plain `dict` to this module's one entry point (`parse_auth_config`)
  however they want -- TOML, JSON, an API request body, a Python
  literal in a test.
- Do any secret STORAGE or transport of its own. The one indirection
  this module resolves is the same `<field>_env` / per-entry
  `{"env": "VAR_NAME"}` convention already established elsewhere in
  this codebase (see app/cli/auth.py's `token`/`token_env` and
  `username_env`/`password_env`) -- i.e. "read this one named
  environment variable." Anything more elaborate (a vault or
  secrets-manager fetch) is explicitly the caller's job, per this
  task's own framing: this module hands back normalized data: for the
  caller's HTTP transport and secret handling to take from there.

This is a NEW, standalone module -- not an edit to, nor a replacement
for, app/cli/auth.py. That file is CLI-owned, performs the actual form
-login POST over httpx, and is wired into the `scan` command; none of
that changes here. This module lives under app/engine/security/
specifically so it has zero CLI/httpx/pydantic dependency and can be
reused from CLI, API, or any future HTTP transport layer without
dragging any of those in -- the same "engine-purity boundary"
reasoning app/engine/scanners/base.py already documents for itself.

REDACTION CONTRACT: every validation-error message, and every
`repr()`/`str()`/`.redacted_dict()` of a normalized result, is
guaranteed not to contain a raw secret value (a token, a password, or
a header/cookie value this module resolved via `{"env": ...}`
indirection or whose NAME matches a sensitive-looking pattern -- see
`_SENSITIVE_NAME_MARKERS`). The actual values remain reachable through
each normalized object's real attributes (`.headers`, `.cookies`,
`.username`, `.password`, etc.) -- redaction governs how errors and
representations are RENDERED, not whether the data is usable by the
caller who asked for it. See each parse function's docstring for
exactly what is/isn't redacted in its own errors.

Pure stdlib -- no pydantic, no tomllib, no httpx, no third-party
dependency of any kind. This is deliberate: it means this module is
importable and fully unit-testable in ANY environment this project's
CI or a contributor's sandbox might run in, regardless of which
optional dependencies happen to be installed.
"""

from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class AuthMode(StrEnum):
    BEARER = "bearer"
    BASIC = "basic"
    STATIC_HEADERS = "static_headers"
    STATIC_COOKIES = "static_cookies"
    FORM = "form"


VALID_MODES: tuple[str, ...] = tuple(mode.value for mode in AuthMode)


class AuthConfigError(Exception):
    """Raised only by `parse_auth_config_or_raise` (the fail-fast
    convenience wrapper). Message text is already redacted per this
    module's REDACTION CONTRACT. Prefer `parse_auth_config` directly
    when you want ALL detected problems at once instead of just the
    first.
    """


_REDACTED = "***REDACTED***"

# Best-effort heuristic for deciding whether a static header/cookie
# NAME looks sensitive enough that its value should be redacted in
# error text / representations even when the config author supplied
# it as a plain literal instead of via `{"env": ...}` indirection
# (which is ALWAYS redacted regardless of name -- this heuristic only
# covers the literal-value case). Mirrors csrf_scanner.py's own
# `_SESSION_COOKIE_MARKERS` naming-heuristic precedent for the same
# reason. Documented as a KNOWN LIMITATION: an unusually-named literal
# secret that matches none of these markers will not be caught by this
# specific heuristic.
_SENSITIVE_NAME_MARKERS = (
    "token", "secret", "key", "auth", "session", "sid", "password",
    "pwd", "credential", "cookie", "jwt", "apikey", "api_key",
)

_URL_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)
_SUCCESS_INDICATOR_KEYS = ("status_code", "redirect_url", "cookie_name")


# ---------------------------------------------------------------------------
# normalized result types
# ---------------------------------------------------------------------------


@dataclass
class NormalizedAuth:
    """Ready-to-apply headers/cookies for bearer, basic, static_headers,
    and static_cookies modes. Both `headers` and `cookies` always
    exist (one is simply empty for header-only/cookie-only modes) so a
    caller can treat every mode uniformly:

        result = parse_auth_config(config)
        client.headers.update(result.normalized.headers)   # no-op if empty
        client.cookies.update(result.normalized.cookies)    # no-op if empty

    rather than branching on `.mode` again after this module already
    did that work.
    """

    mode: AuthMode
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    # NAMES (never values) of headers/cookies that were either sourced
    # from an `{"env": ...}` indirection or matched
    # `_SENSITIVE_NAME_MARKERS` as a literal. Purely informational --
    # lets a caller's own logging code know which entries to treat
    # carefully without re-deriving the heuristic itself.
    sensitive_keys: frozenset[str] = field(default_factory=frozenset)

    def redacted_dict(self) -> dict[str, Any]:
        """A fully-redacted plain dict, safe to log/print/serialize as-is."""
        return {
            "mode": self.mode.value,
            "headers": {k: (_REDACTED if k in self.sensitive_keys else v) for k, v in self.headers.items()},
            "cookies": {k: (_REDACTED if k in self.sensitive_keys else v) for k, v in self.cookies.items()},
        }

    def __repr__(self) -> str:
        return f"NormalizedAuth({self.redacted_dict()!r})"

    __str__ = __repr__


@dataclass
class NormalizedFormLogin:
    """A validated form-login CONFIGURATION -- not a session. No login
    was attempted; `username`/`password` are resolved (from the
    environment) and ready for whichever HTTP transport layer performs
    the actual POST. `unresolved_auto_fields` names any `extra_fields`
    entries whose value was the literal "auto" (this module's
    equivalent of app/cli/auth.py's CSRF-token auto-scrape) -- resolving
    those requires fetching the login page first, which this module
    deliberately does not do; the transport layer that eventually
    performs the login owns that step.
    """

    mode: AuthMode  # always AuthMode.FORM
    login_url: str
    username_field: str
    password_field: str
    username: str
    password: str
    extra_fields: dict[str, str]  # literal (non-"auto") extra fields only
    unresolved_auto_fields: tuple[str, ...]
    success_indicator: dict[str, Any]  # exactly one of status_code/redirect_url/cookie_name

    def redacted_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "login_url": self.login_url,
            "username_field": self.username_field,
            "password_field": self.password_field,
            "username": _REDACTED,
            "password": _REDACTED,
            "extra_fields": {name: _REDACTED for name in self.extra_fields},
            "unresolved_auto_fields": list(self.unresolved_auto_fields),
            "success_indicator": dict(self.success_indicator),
        }

    def __repr__(self) -> str:
        return f"NormalizedFormLogin({self.redacted_dict()!r})"

    __str__ = __repr__


@dataclass
class AuthValidationResult:
    """Returned by `parse_auth_config`. Exactly one of `normalized`/
    `errors` is meaningful: a valid config has `normalized` set and
    `errors` empty; an invalid one has `normalized=None` and one or
    more entries in `errors` -- ALL problems detected for that config,
    not just the first, so a config missing three required fields
    gets three error strings back in one call, not three round-trips.
    Every string in `errors` is already redacted per this module's
    REDACTION CONTRACT.
    """

    normalized: NormalizedAuth | NormalizedFormLogin | None
    errors: tuple[str, ...] = ()

    @property
    def is_valid(self) -> bool:
        return self.normalized is not None and not self.errors


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------


def _resolve_literal_or_env(
    section: dict[str, Any],
    literal_key: str,
    env_key: str,
    errors: list[str],
) -> str | None:
    """Resolves a value nameable either literally (`literal_key`) or via
    an environment-variable indirection (`env_key`) -- mirrors
    app/cli/auth.py's `token`/`token_env` convention. On any problem,
    appends a redacted error (never including the literal value, if
    any was given) to `errors` and returns None.
    """
    literal_value = section.get(literal_key)
    env_name = section.get(env_key)

    if literal_value and env_name:
        errors.append(f"specify only one of '{literal_key}' or '{env_key}', not both")
        return None
    if env_name:
        value = os.environ.get(env_name)
        if not value:
            errors.append(f"environment variable '{env_name}' (referenced by '{env_key}') is not set")
            return None
        return value
    if literal_value:
        if not isinstance(literal_value, str):
            errors.append(f"'{literal_key}' must be a string")
            return None
        return literal_value
    errors.append(f"requires '{literal_key}' or '{env_key}'")
    return None


def _resolve_dict_values(
    raw: dict[str, Any],
    field_label: str,
    errors: list[str],
) -> tuple[dict[str, str], frozenset[str]]:
    """Resolves a {name: value} mapping (headers or cookies) where each
    `value` is either a plain, non-empty string (literal) or a
    single-key dict `{"env": "VAR_NAME"}` (env indirection -- applied
    per-entry here since header/cookie NAMES are caller-chosen, unlike
    the fixed field names `_resolve_literal_or_env` pairs with a
    sibling `_env` key).

    Returns (resolved_values, sensitive_names). `sensitive_names` is
    every key resolved via env indirection, PLUS every key whose own
    NAME matches `_SENSITIVE_NAME_MARKERS` even when given as a
    literal. Any problem appends a redacted error to `errors` (never
    including a literal value that happened to be present) and skips
    that one entry rather than aborting the whole dict.
    """
    resolved: dict[str, str] = {}
    sensitive: set[str] = set()

    for name, value in raw.items():
        if not name or not isinstance(name, str):
            errors.append(f"{field_label}: every entry needs a non-empty string name")
            continue
        if isinstance(value, dict):
            if set(value.keys()) != {"env"}:
                errors.append(f"{field_label}['{name}']: env-indirection must be exactly {{'env': 'VAR_NAME'}}")
                continue
            env_name = value["env"]
            resolved_value = os.environ.get(env_name) if env_name else None
            if not resolved_value:
                errors.append(f"{field_label}['{name}']: environment variable '{env_name}' is not set")
                continue
            resolved[name] = resolved_value
            sensitive.add(name)
        elif isinstance(value, str):
            if not value:
                errors.append(f"{field_label}['{name}']: value must not be empty")
                continue
            resolved[name] = value
            if any(marker in name.lower() for marker in _SENSITIVE_NAME_MARKERS):
                sensitive.add(name)
        else:
            errors.append(
                f"{field_label}['{name}']: value must be a string or {{'env': 'VAR_NAME'}}, got {type(value).__name__}"
            )

    return resolved, frozenset(sensitive)


def _prefixed(mode_name: str, errors: list[str]) -> tuple[str, ...]:
    return tuple(f"auth mode '{mode_name}': {message}" for message in errors)


# ---------------------------------------------------------------------------
# per-mode parsers
# ---------------------------------------------------------------------------


def _parse_bearer(auth: dict[str, Any]) -> AuthValidationResult:
    """`token` (literal) or `token_env` (environment indirection),
    exactly one. Normalizes to a single `Authorization: Bearer <token>`
    header, always marked sensitive.
    """
    errors: list[str] = []
    token = _resolve_literal_or_env(auth, "token", "token_env", errors)
    if errors:
        return AuthValidationResult(normalized=None, errors=_prefixed("bearer", errors))
    return AuthValidationResult(
        normalized=NormalizedAuth(
            mode=AuthMode.BEARER,
            headers={"Authorization": f"Bearer {token}"},
            sensitive_keys=frozenset({"Authorization"}),
        )
    )


def _parse_basic(auth: dict[str, Any]) -> AuthValidationResult:
    """`username`/`username_env` and `password`/`password_env`, same
    literal-or-env flexibility as bearer. Normalizes to a single
    base64-encoded `Authorization: Basic <...>` header, always marked
    sensitive.

    RFC 7617 specifies the user-pass pair is Latin-1 encoded before
    base64 -- NOT UTF-8 -- which most HTTP client libraries do not
    correct for automatically. A username/password containing a
    character outside Latin-1 is therefore rejected here as a
    validation error (the alternative -- silently mis-encoding with
    UTF-8 -- would produce a header the target server most likely
    rejects, with no indication why).
    """
    errors: list[str] = []
    username = _resolve_literal_or_env(auth, "username", "username_env", errors)
    password = _resolve_literal_or_env(auth, "password", "password_env", errors)
    if errors:
        return AuthValidationResult(normalized=None, errors=_prefixed("basic", errors))

    try:
        credential_bytes = f"{username}:{password}".encode("latin-1")
    except UnicodeEncodeError:
        return AuthValidationResult(
            normalized=None,
            errors=("auth mode 'basic': username/password must be encodable as Latin-1 per RFC 7617",),
        )

    encoded = base64.b64encode(credential_bytes).decode("ascii")
    return AuthValidationResult(
        normalized=NormalizedAuth(
            mode=AuthMode.BASIC,
            headers={"Authorization": f"Basic {encoded}"},
            sensitive_keys=frozenset({"Authorization"}),
        )
    )


def _parse_static_headers(auth: dict[str, Any]) -> AuthValidationResult:
    """`headers`: a non-empty mapping of header name -> literal string
    or `{"env": "VAR_NAME"}`. See `_resolve_dict_values`.
    """
    headers_raw = auth.get("headers")
    if not isinstance(headers_raw, dict) or not headers_raw:
        return AuthValidationResult(
            normalized=None, errors=("auth mode 'static_headers' requires a non-empty 'headers' mapping",)
        )
    errors: list[str] = []
    resolved, sensitive = _resolve_dict_values(headers_raw, "headers", errors)
    if errors:
        return AuthValidationResult(normalized=None, errors=_prefixed("static_headers", errors))
    return AuthValidationResult(
        normalized=NormalizedAuth(mode=AuthMode.STATIC_HEADERS, headers=resolved, sensitive_keys=sensitive)
    )


def _parse_static_cookies(auth: dict[str, Any]) -> AuthValidationResult:
    """`cookies`: a non-empty mapping of cookie name -> literal string
    or `{"env": "VAR_NAME"}`. See `_resolve_dict_values`.
    """
    cookies_raw = auth.get("cookies")
    if not isinstance(cookies_raw, dict) or not cookies_raw:
        return AuthValidationResult(
            normalized=None, errors=("auth mode 'static_cookies' requires a non-empty 'cookies' mapping",)
        )
    errors: list[str] = []
    resolved, sensitive = _resolve_dict_values(cookies_raw, "cookies", errors)
    if errors:
        return AuthValidationResult(normalized=None, errors=_prefixed("static_cookies", errors))
    return AuthValidationResult(
        normalized=NormalizedAuth(mode=AuthMode.STATIC_COOKIES, cookies=resolved, sensitive_keys=sensitive)
    )


def _parse_form(auth: dict[str, Any]) -> AuthValidationResult:
    """Validates a form-login CONFIGURATION -- performs no login.

    Required: `login_url` (http/https), `username_field`,
    `password_field`, `username_env`, `password_env` (credentials are
    ENV-ONLY here, no literal fallback -- deliberately stricter than
    bearer/basic: matches app/cli/auth.py's existing hard requirement
    for form mode, "credentials are read from the environment, never
    stored in the config file", on the theory that a form config is
    far more likely to end up checked into a repo alongside test
    fixtures than a one-off bearer token is), and `success_indicator`
    with exactly one of status_code/redirect_url/cookie_name.

    `extra_fields` entries may be a literal string or the sentinel
    string "auto" (meaning "scrape this field's value from the login
    page at request time" -- app/cli/auth.py's existing convention);
    "auto" entries are validated as structurally fine and surfaced via
    `NormalizedFormLogin.unresolved_auto_fields` rather than resolved,
    since resolving them requires a network fetch this module does not
    perform.
    """
    errors: list[str] = []

    login_url = auth.get("login_url")
    if not login_url or not isinstance(login_url, str) or not _URL_SCHEME_RE.match(login_url):
        errors.append("'login_url' is required and must be an http:// or https:// URL")

    username_field = auth.get("username_field")
    if not username_field or not isinstance(username_field, str):
        errors.append("'username_field' is required")

    password_field = auth.get("password_field")
    if not password_field or not isinstance(password_field, str):
        errors.append("'password_field' is required")

    username_env = auth.get("username_env")
    username = None
    if not username_env:
        errors.append("'username_env' is required (form-mode credentials must come from the environment)")
    else:
        username = os.environ.get(username_env)
        if not username:
            errors.append(f"environment variable '{username_env}' (username_env) is not set")

    password_env = auth.get("password_env")
    password = None
    if not password_env:
        errors.append("'password_env' is required (form-mode credentials must come from the environment)")
    else:
        password = os.environ.get(password_env)
        if not password:
            errors.append(f"environment variable '{password_env}' (password_env) is not set")

    extra_fields_raw = auth.get("extra_fields") or {}
    extra_fields: dict[str, str] = {}
    unresolved_auto: list[str] = []
    if not isinstance(extra_fields_raw, dict):
        errors.append("'extra_fields' must be a mapping if given")
    else:
        for name, value in extra_fields_raw.items():
            if not name or not isinstance(name, str):
                errors.append("'extra_fields' entries need a non-empty string name")
                continue
            if value == "auto":
                unresolved_auto.append(name)
            elif isinstance(value, str):
                extra_fields[name] = value
            else:
                errors.append(f"extra_fields['{name}']: value must be a string or the literal 'auto'")

    success_indicator = auth.get("success_indicator")
    if not isinstance(success_indicator, dict) or not any(key in success_indicator for key in _SUCCESS_INDICATOR_KEYS):
        errors.append("'success_indicator' is required, with one of: " + ", ".join(_SUCCESS_INDICATOR_KEYS))
    else:
        present = [key for key in _SUCCESS_INDICATOR_KEYS if key in success_indicator]
        if len(present) > 1:
            errors.append(
                f"'success_indicator' must specify exactly one of {_SUCCESS_INDICATOR_KEYS}, got {present}"
            )

    if errors:
        return AuthValidationResult(normalized=None, errors=_prefixed("form", errors))

    return AuthValidationResult(
        normalized=NormalizedFormLogin(
            mode=AuthMode.FORM,
            login_url=login_url,
            username_field=username_field,
            password_field=password_field,
            username=username,
            password=password,
            extra_fields=extra_fields,
            unresolved_auto_fields=tuple(unresolved_auto),
            success_indicator=dict(success_indicator),
        )
    )


_PARSERS = {
    AuthMode.BEARER: _parse_bearer,
    AuthMode.BASIC: _parse_basic,
    AuthMode.STATIC_HEADERS: _parse_static_headers,
    AuthMode.STATIC_COOKIES: _parse_static_cookies,
    AuthMode.FORM: _parse_form,
}


# ---------------------------------------------------------------------------
# public entry points
# ---------------------------------------------------------------------------


def parse_auth_config(config: dict[str, Any]) -> AuthValidationResult:
    """Single entry point. `config` is a plain dict shaped like:

        {"auth": {"mode": "bearer" | "basic" | "static_headers" |
                          "static_cookies" | "form",
                  ...mode-specific fields...}}

    -- the same top-level shape app/cli/auth.py's TOML config already
    uses, but this function does not load or parse a file itself; the
    caller owns getting a dict here however it wants.

    Never raises for a malformed/invalid config -- every problem is
    collected into the returned `AuthValidationResult.errors` instead.
    The only way to get an exception from this module's public surface
    is `parse_auth_config_or_raise` below.
    """
    if not isinstance(config, dict):
        return AuthValidationResult(normalized=None, errors=("config must be a mapping",))

    auth = config.get("auth")
    if not isinstance(auth, dict):
        return AuthValidationResult(normalized=None, errors=("config must contain an 'auth' mapping",))

    mode = auth.get("mode")
    if mode not in VALID_MODES:
        return AuthValidationResult(normalized=None, errors=(f"'auth.mode' must be one of {VALID_MODES}, got {mode!r}",))

    return _PARSERS[AuthMode(mode)](auth)


def parse_auth_config_or_raise(config: dict[str, Any]) -> NormalizedAuth | NormalizedFormLogin:
    """Fail-fast convenience wrapper: raises AuthConfigError (redacted
    message, all errors joined) instead of returning an
    AuthValidationResult. Prefer `parse_auth_config` when you want to
    inspect every detected problem rather than just get-or-throw.
    """
    result = parse_auth_config(config)
    if not result.is_valid:
        raise AuthConfigError("; ".join(result.errors))
    return result.normalized
