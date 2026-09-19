"""
Pure recursive redaction helper.

`redact(data)` walks an arbitrary Python value (dicts, lists, tuples,
sets, strings, and scalars, arbitrarily nested) and returns a NEW value
with sensitive material replaced by a fixed marker. The input is never
mutated -- every container is rebuilt from scratch, so it's safe to
call on live objects (report payloads, request/response history,
exception args, log records) without risk of corrupting them.

Two independent redaction mechanisms are combined:

1. KEY-BASED: if a dict key normalizes to something that looks like a
   secret (password, token, api key, authorization, cookie, session
   id, ...), the entire value under that key is replaced with the
   marker -- regardless of whether the value is a scalar, a dict, or a
   list. This is what handles "Cookies and session identifiers" as a
   whole sub-object, not just a leaf string.

2. CONTENT-BASED: every string leaf (even ones NOT under a sensitive
   key -- e.g. a raw log line, or a full URL passed around as a plain
   string) is scanned for two patterns and had matches redacted
   in-place within the string:
     - `key=value` pairs in query-string-shaped text where `key` is
       one of the sensitive names (handles "URL query secrets" like
       `?api_key=...&session_id=...`).
     - `<Scheme> <credential>` pairs matching common auth-header
       schemes (`Bearer`, `Basic`, `Token`, `Digest`), so an
       `Authorization: Bearer sk_live_...` value -- wherever it shows
       up, header dict or log string -- becomes
       `Authorization: Bearer ***REDACTED***`.

Known, deliberate trade-offs (documented rather than "fixed", since
over-redacting is the safe failure mode for this use case):

* Key matching is substring-based on a normalized (lowercased,
  alnum-only) key, e.g. "X-Api-Key", "api_key", and "apiKey" all match.
  This means a key like "author" also matches "auth"-adjacent
  patterns; "auth" itself is intentionally NOT in the default pattern
  list to avoid that specific collision, but callers with unusual
  schemas should review `DEFAULT_SENSITIVE_SUBSTRINGS` for their data.
* Custom objects (dataclass instances, ORM models, exception objects
  that aren't plain dict/list/tuple/set) are treated as opaque scalars
  and passed through unchanged. Convert them to dicts (e.g. via
  `vars()`, `.__dict__`, or a serializer) before calling `redact` if
  they may carry secrets as attributes.
* This is a best-effort text scanner, not a parser -- it will not
  catch secrets embedded in exotic encodings (e.g. base64-wrapped JSON
  containing a token) or split across multiple fields.
"""

from __future__ import annotations

import re
from typing import Any, FrozenSet, Iterable, Optional

REDACTED: str = "***REDACTED***"
REDACTED_BYTES: bytes = REDACTED.encode("ascii")

# Normalized (lowercase, alphanumeric-only) substrings that mark a key
# as sensitive. "auth" (bare) is deliberately omitted -- "authorization"
# covers the header/field name without colliding with keys like
# "author".
DEFAULT_SENSITIVE_SUBSTRINGS: FrozenSet[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "authorization",
        "cookie",
        "setcookie",
        "sessionid",
        "session",
        "bearer",
        "clientsecret",
        "privatekey",
        "csrf",
        "xsrf",
    }
)

_KEY_NORMALIZE_RE = re.compile(r"[^a-z0-9]")

# Matches `key=value` pairs (query-string shaped) where key is one of
# the sensitive names. Value is anything up to the next `&`,
# whitespace, quote, angle bracket, or `#`.
_QUERY_SECRET_RE = re.compile(
    r"(?i)\b(?P<key>password|passwd|pwd|token|api[_-]?key|access[_-]?key|"
    r"secret|session(?:[_-]?id)?|client[_-]?secret|csrf(?:[_-]?token)?)"
    r"(?P<eq>=)(?P<value>[^&\s\"'<>#]+)"
)

# Matches `<Scheme> <credential>` pairs for common auth header schemes.
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(?P<scheme>Bearer|Basic|Token|Digest)\s+(?P<credential>[A-Za-z0-9\-_.~+/=]{4,})"
)


def _normalize_key(key: Any) -> str:
    return _KEY_NORMALIZE_RE.sub("", str(key).lower())


def _is_sensitive_key(key: Any, sensitive_substrings: FrozenSet[str]) -> bool:
    normalized = _normalize_key(key)
    if not normalized:
        return False
    return any(pattern in normalized for pattern in sensitive_substrings)


def _redact_query_secrets(text: str) -> str:
    return _QUERY_SECRET_RE.sub(lambda m: f"{m.group('key')}{m.group('eq')}{REDACTED}", text)


def _redact_auth_schemes(text: str) -> str:
    return _AUTH_SCHEME_RE.sub(lambda m: f"{m.group('scheme')} {REDACTED}", text)


def _redact_string_content(text: str) -> str:
    return _redact_auth_schemes(_redact_query_secrets(text))


def _redact_value(value: Any, sensitive_substrings: FrozenSet[str], *, key: Any = None, _under_sensitive_key: bool = False) -> Any:
    if _under_sensitive_key:
        # Whole subtree is sensitive -- collapse it entirely rather
        # than recursing into it. A single fixed marker regardless of
        # original type keeps redacted output shape simple and
        # unambiguous to consumers (reports/logs).
        return REDACTED_BYTES if isinstance(value, bytes) else REDACTED

    if isinstance(value, dict):
        return {
            k: _redact_value(v, sensitive_substrings, key=k, _under_sensitive_key=_is_sensitive_key(k, sensitive_substrings))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_value(v, sensitive_substrings) for v in value]
    if isinstance(value, tuple):
        return tuple(_redact_value(v, sensitive_substrings) for v in value)
    if isinstance(value, (set, frozenset)):
        redacted_items = {_redact_value(v, sensitive_substrings) for v in value}
        return frozenset(redacted_items) if isinstance(value, frozenset) else redacted_items
    if isinstance(value, str):
        return _redact_string_content(value)
    # bytes, int, float, bool, None, and any other opaque scalar pass
    # through unchanged (see module docstring re: custom objects).
    return value


def redact(data: Any, *, extra_sensitive_keys: Optional[Iterable[str]] = None) -> Any:
    """Return a redacted deep copy of `data`. `data` itself is never mutated.

    `extra_sensitive_keys` lets callers extend the default key-name
    pattern list (e.g. `redact(payload, extra_sensitive_keys=["ssn", "x_internal_secret"])`).
    """
    sensitive_substrings = DEFAULT_SENSITIVE_SUBSTRINGS
    if extra_sensitive_keys:
        sensitive_substrings = DEFAULT_SENSITIVE_SUBSTRINGS | {_normalize_key(k) for k in extra_sensitive_keys}
    return _redact_value(data, sensitive_substrings)
