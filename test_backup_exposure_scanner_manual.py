"""
Compact synthetic test for backup_exposure_scanner.py.

Not wired into tests/ (per EFFICIENCY RULES: this round's tests are
sharp synthetic assertions, not a full pytest suite integration). Run
directly: `python3 test_backup_exposure_scanner_manual.py`.

Exercises the pure content-validation + secret-pattern logic in
isolation (no network, no httpx client needed) since that's where all
the actual decision-making lives; the async run() orchestration around
it mirrors sensitive_file_scanner.py's already-reviewed pattern
exactly (baseline soft-404 comparison, semaphore-bounded gather,
reproduce-before-confirm).
"""

import sys
import types
from dataclasses import dataclass

# pydantic is not installed in this sandbox (no network access to pip
# install it -- see KNOWN LIMITATIONS in the handoff). It's only
# transitively imported via app.config.settings for a settings object
# this test never touches (DIRECTORY_SCANNER_CONCURRENCY/DELAY_SECONDS
# are only read inside run(), which this test does not exercise -- see
# module docstring). Stubbing both transitive imports here lets us
# import and test the REAL validation/secret-pattern functions instead
# of a copy-pasted duplicate of the logic.
_fake_settings_module = types.ModuleType("app.config.settings")
_fake_settings_module.get_settings = lambda: None  # never called by the functions under test
sys.modules.setdefault("app.config.settings", _fake_settings_module)

_fake_target_validation_module = types.ModuleType("app.engine.security.target_validation")
_fake_target_validation_module.revalidate_before_connect = lambda *a, **k: None
sys.modules.setdefault("app.engine.security.target_validation", _fake_target_validation_module)

# httpx is also not installed in this sandbox. http_client.py only
# needs it importable and needs a few attributes to exist for its own
# (unexercised-by-this-test) type hints/exception tuples to resolve at
# def-time; none of its actual network code path runs in this test.
_fake_httpx_module = types.ModuleType("httpx")


class _FakeHttpxError(Exception):
    pass


_fake_httpx_module.AsyncClient = object
_fake_httpx_module.Limits = lambda **k: None
_fake_httpx_module.TimeoutException = _FakeHttpxError
_fake_httpx_module.TransportError = _FakeHttpxError
_fake_httpx_module.HTTPError = _FakeHttpxError
sys.modules.setdefault("httpx", _fake_httpx_module)

from app.engine.scanners.backup_exposure_scanner import (
    _matched_secret_pattern,
    validate_backup_content,
    validate_vcs_content,
)


@dataclass
class FakeResponse:
    status_code: int
    headers: dict
    text: str
    truncated: bool = False
    elapsed_seconds: float = 0.01


def check(label: str, condition: bool) -> None:
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {label}")
    assert condition, label


# --- 1. .git/HEAD with real-looking git ref content -> validated -----------
git_head_good = FakeResponse(200, {"content-type": "text/plain"}, "ref: refs/heads/main\n")
v = validate_vcs_content(".git/HEAD", git_head_good)
check("git HEAD with real ref content -> validated as Git HEAD reference", v is not None and v.signature == "Git HEAD reference")

# --- 2. .git/config that's actually just the site's generic error page -----
git_head_html_fallback = FakeResponse(200, {"content-type": "text/html"}, "<html><head><title>Not Found</title></head><body>404</body></html>")
v2 = validate_vcs_content(".git/config", git_head_html_fallback)
check(".git/config returning an HTML fallback page -> NOT validated", v2 is None)

# --- 3. Backup file with a DB-password-looking secret pattern --------------
backup_with_secret_text = (
    "<?php\ndefine('DB_HOST', 'localhost');\n"
    "define('DB_PASSWORD', 'Sup3rSecretPass!');\n"
    "$config = true;\n"
)
backup_with_secret = FakeResponse(200, {"content-type": "text/plain"}, backup_with_secret_text)
vb = validate_backup_content("wp-config.php.bak", backup_with_secret)
check("backup file with config markers -> validated as config/source-like", vb is not None and vb.severity == "medium")
secret = _matched_secret_pattern(backup_with_secret_text)
check("DB_PASSWORD assignment -> secret pattern matched (severity should upgrade to high)", secret is not None)

# --- 4. Backup file that exists but is generic/empty-looking (no secret) ---
backup_generic_text = "# just a comment\nfoo = 1\n"
backup_generic = FakeResponse(200, {"content-type": "text/plain"}, backup_generic_text)
vg = validate_backup_content("settings.py.bak", backup_generic)
check("generic key=value backup content -> still validated (config-shaped)", vg is not None)
secret_g = _matched_secret_pattern(backup_generic_text)
check("generic backup content -> no secret pattern matched (stays medium)", secret_g is None)

# --- 5. Backup path returns the site's normal HTML page (soft-404-ish) -----
backup_html = FakeResponse(200, {"content-type": "text/html"}, "<html><body><h1>Welcome</h1></body></html>")
vh = validate_backup_content("config.bak", backup_html)
check("backup path returning ordinary HTML page -> rejected outright", vh is None)

# --- 6. AWS-shaped access key ID in a backup file --------------------------
aws_text = "aws_access_key_id = AKIAABCDEFGHIJKLMNOP\naws_secret_access_key = xxxx\n"
secret_aws = _matched_secret_pattern(aws_text)
check("AKIA-prefixed key -> secret pattern matched", secret_aws is not None)

print("\nAll assertions passed.")
