"""
Tests for redaction.py.

Runnable either with pytest (`pytest test_redaction.py -v`) or directly
as a script (`python3 test_redaction.py`) -- the __main__ block at the
bottom collects and runs every `test_*` function with no dependency on
pytest being installed.
"""

import copy
import sys

from app.core.redaction import REDACTED, redact


# ---------------------------------------------------------------------
# No-mutation proofs
# ---------------------------------------------------------------------

def test_does_not_mutate_nested_input():
    original = {
        "user": {
            "name": "Ada Lovelace",
            "password": "hunter2",
            "tokens": ["tok_live_abc", "tok_live_def"],
        },
        "cookies": {"session_id": "sid_123", "theme": "dark"},
        "history": [
            {"url": "https://api.example.com/x?api_key=abcd1234&page=2", "status": 200},
            {"headers": {"Authorization": "Bearer sk_live_topsecret"}},
        ],
    }
    snapshot = copy.deepcopy(original)

    result = redact(original)

    assert original == snapshot, "input dict was mutated"
    assert result != original, "sanity check: redaction should have changed something"


def test_returns_new_container_objects_not_aliases():
    original = {"password": "x", "nested": {"a": [1, 2, {"token": "y"}]}}
    result = redact(original)

    assert result is not original
    assert result["nested"] is not original["nested"]
    assert result["nested"]["a"] is not original["nested"]["a"]
    # Original nested list/dict identities and values are untouched.
    assert original["nested"]["a"][2]["token"] == "y"


def test_list_input_not_mutated():
    original = [{"password": "p1"}, {"password": "p2"}, "plain string"]
    snapshot = copy.deepcopy(original)

    redact(original)

    assert original == snapshot


# ---------------------------------------------------------------------
# Category: passwords
# ---------------------------------------------------------------------

def test_password_key_redacted():
    result = redact({"password": "hunter2", "username": "ada"})
    assert result["password"] == REDACTED
    assert result["username"] == "ada"


def test_password_variants_redacted():
    result = redact({"passwd": "a", "pwd": "b", "user_password": "c", "PASSWORD": "d"})
    assert all(v == REDACTED for v in result.values())


# ---------------------------------------------------------------------
# Category: Authorization headers
# ---------------------------------------------------------------------

def test_authorization_header_key_redacted():
    result = redact({"headers": {"Authorization": "Bearer sk_live_abc123", "Content-Type": "application/json"}})
    assert result["headers"]["Authorization"] == REDACTED
    assert result["headers"]["Content-Type"] == "application/json"


def test_authorization_scheme_redacted_inside_plain_string():
    # e.g. a raw log line, not under an "Authorization" key at all.
    log_line = 'Sent request with header Authorization: Bearer sk_live_abc123XYZ'
    result = redact(log_line)
    assert "sk_live_abc123XYZ" not in result
    assert f"Bearer {REDACTED}" in result


def test_basic_auth_scheme_redacted():
    result = redact("curl -H 'Authorization: Basic dXNlcjpwYXNz'")
    assert "dXNlcjpwYXNz" not in result
    assert f"Basic {REDACTED}" in result


# ---------------------------------------------------------------------
# Category: API keys and tokens
# ---------------------------------------------------------------------

def test_api_key_and_token_keys_redacted():
    result = redact({"api_key": "abc", "apiKey": "def", "access_token": "ghi", "X-Api-Key": "jkl"})
    assert all(v == REDACTED for v in result.values())


def test_token_list_value_fully_collapsed():
    result = redact({"tokens": ["tok_1", "tok_2", "tok_3"]})
    # Whole list collapses to the marker since the KEY is sensitive.
    assert result["tokens"] == REDACTED


# ---------------------------------------------------------------------
# Category: cookies and session identifiers
# ---------------------------------------------------------------------

def test_cookie_dict_collapsed_wholesale():
    result = redact({"cookies": {"session": "sid_abc", "theme": "dark"}, "page": "home"})
    assert result["cookies"] == REDACTED
    assert result["page"] == "home"


def test_session_id_key_redacted():
    result = redact({"session_id": "sid_abc", "sessionId": "sid_def"})
    assert result["session_id"] == REDACTED
    assert result["sessionId"] == REDACTED


def test_set_cookie_header_redacted():
    result = redact({"Set-Cookie": "sessionid=abc123; Path=/; HttpOnly"})
    assert result["Set-Cookie"] == REDACTED


# ---------------------------------------------------------------------
# Category: URL query secrets
# ---------------------------------------------------------------------

def test_url_query_secret_redacted_preserves_other_params():
    url = "https://api.example.com/search?q=hello&api_key=abcd1234&page=2"
    result = redact(url)
    assert "abcd1234" not in result
    assert "q=hello" in result
    assert "page=2" in result
    assert "api_key=" + REDACTED in result


def test_multiple_query_secrets_in_one_string():
    url = "https://x.example.com/cb?token=tok_1&session_id=sid_1&ok=true"
    result = redact(url)
    assert "tok_1" not in result
    assert "sid_1" not in result
    assert "ok=true" in result


def test_query_secret_inside_nested_history_entry():
    history = [
        {"event": "redirect", "url": "https://x.example.com/x?access_key=SECRET99&region=us"},
    ]
    result = redact(history)
    assert "SECRET99" not in result[0]["url"]
    assert "region=us" in result[0]["url"]


# ---------------------------------------------------------------------
# Category: nested dictionaries and lists
# ---------------------------------------------------------------------

def test_deeply_nested_structure():
    payload = {
        "report": {
            "requests": [
                {
                    "url": "https://x.example.com/?token=deep_secret_1",
                    "headers": {"Authorization": "Bearer deep_secret_2", "Accept": "*/*"},
                    "cookies": {"sid": "deep_secret_3"},
                },
                {"note": "no secrets here", "count": 3},
            ],
            "meta": {"password": "deep_secret_4", "ok": True},
        }
    }
    result = redact(payload)

    req0 = result["report"]["requests"][0]
    assert "deep_secret_1" not in req0["url"]
    assert req0["headers"]["Authorization"] == REDACTED
    assert req0["headers"]["Accept"] == "*/*"
    assert req0["cookies"] == REDACTED

    req1 = result["report"]["requests"][1]
    assert req1 == {"note": "no secrets here", "count": 3}

    assert result["report"]["meta"]["password"] == REDACTED
    assert result["report"]["meta"]["ok"] is True


def test_tuple_and_set_supported_without_mutation():
    original = ({"password": "p"}, {"token": "t"})
    snapshot = copy.deepcopy(original)
    result = redact(original)
    assert original == snapshot
    assert isinstance(result, tuple)
    assert result[0]["password"] == REDACTED
    assert result[1]["token"] == REDACTED


# ---------------------------------------------------------------------
# Negative / non-sensitive passthrough
# ---------------------------------------------------------------------

def test_non_sensitive_fields_untouched():
    payload = {"id": 42, "name": "widget", "active": True, "score": 3.14, "tags": ["a", "b"], "meta": None}
    result = redact(payload)
    assert result == payload


def test_idempotent():
    payload = {"password": "p", "url": "https://x.example.com/?token=abc"}
    once = redact(payload)
    twice = redact(once)
    assert once == twice


# ---------------------------------------------------------------------
# extra_sensitive_keys
# ---------------------------------------------------------------------

def test_extra_sensitive_keys_extend_defaults():
    result = redact({"ssn": "123-45-6789", "name": "ada"}, extra_sensitive_keys=["ssn"])
    assert result["ssn"] == REDACTED
    assert result["name"] == "ada"


def test_extra_sensitive_keys_do_not_affect_other_calls():
    # Regression guard: extra_sensitive_keys must not leak into the
    # module-level default set across calls.
    redact({"ssn": "x"}, extra_sensitive_keys=["ssn"])
    result = redact({"ssn": "123-45-6789"})
    assert result["ssn"] == "123-45-6789"


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in list(globals().items()) if name.startswith("test_") and callable(fn)]
    passed, failed = 0, 0
    for name, fn in tests:
        try:
            fn()
            print(f"  ok   {name}")
            passed += 1
        except AssertionError as exc:
            print(f"  FAIL {name}: {exc}")
            failed += 1
    print(f"\nTOTAL: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
