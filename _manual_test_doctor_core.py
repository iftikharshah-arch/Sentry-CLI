"""
Compact test for app/cli/commands/doctor_core.py -- a mix of pure
synthetic-input assertions (for the branchy pure logic) and a few real,
live calls (safe here because doctor_core.py makes zero network calls
by design -- see its module docstring -- so "live" only ever touches
the interpreter, filesystem, and local env, none of which this
project's "no live network testing" rule is about).

Not wired into tests/, per this project's existing *_core.py test
convention (history_core.py/compare_core.py/version.py are all tested
this way too, outside pytest, in their own handoffs).
"""

import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, ".")

from app.cli.commands.doctor_core import (  # noqa: E402
    CheckStatus,
    check_config_file,
    check_cve_data_source,
    check_output_history_directory,
    check_python_version,
    check_required_dependencies,
    check_scanner_registry,
    run_diagnostics,
    validate_registry,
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


# --- 1. Python version: synthetic ---
check("python_version: 3.11.0 (at floor) -> OK", check_python_version((3, 11, 0)).status == CheckStatus.OK)
check("python_version: 3.12.3 (above floor) -> OK", check_python_version((3, 12, 3)).status == CheckStatus.OK)
check("python_version: 3.10.9 (below floor) -> ERROR", check_python_version((3, 10, 9)).status == CheckStatus.ERROR)

# --- 1b. Python version: live (real interpreter) ---
live_py = check_python_version()
check(f"python_version: live interpreter ({sys.version_info[:3]}) -> OK", live_py.status == CheckStatus.OK)

# --- 2. Required dependencies: synthetic importer ---
def _fake_importer_all_present(name):
    return object()


def _fake_importer_one_missing(name):
    if name == "httpx":
        raise ImportError(f"No module named {name!r}")
    return object()


deps = (("httpx", "httpx", "x"), ("dns", "dnspython", "x"))
check(
    "required_dependencies: all importable -> OK",
    check_required_dependencies(deps, importer=_fake_importer_all_present).status == CheckStatus.OK,
)
result_missing = check_required_dependencies(deps, importer=_fake_importer_one_missing)
check("required_dependencies: one missing -> ERROR", result_missing.status == CheckStatus.ERROR)
check("required_dependencies: missing list names httpx", "httpx" in result_missing.details["missing"])

# --- 2b. Required dependencies: live (real importlib against this sandbox) ---
live_deps = check_required_dependencies()
print(f"    (live) required_dependencies status={live_deps.status}, details={live_deps.details}")
check(
    "required_dependencies: live run completes without raising",
    live_deps.status in (CheckStatus.OK, CheckStatus.ERROR),
)

# --- 3. Output/history directory: live, against a temp dir (never the real ~/.vulnscan) ---
tmp_root = Path(tempfile.mkdtemp(prefix="vulnscan-doctor-test-"))
writable_dir = tmp_root / "history"
result_writable = check_output_history_directory(writable_dir)
check("output_history_directory: fresh writable temp dir -> OK", result_writable.status == CheckStatus.OK)
check("output_history_directory: directory actually created", writable_dir.is_dir())
check(
    "output_history_directory: probe file cleaned up (no leftovers)",
    list(writable_dir.iterdir()) == [],
)

unwritable_dir = tmp_root / "readonly"
unwritable_dir.mkdir()
unwritable_dir.chmod(0o500)  # read+execute, no write
try:
    result_unwritable = check_output_history_directory(unwritable_dir)
    # Root (e.g. some CI containers) can bypass permission bits entirely --
    # only assert ERROR when we can independently confirm the write was
    # actually blocked by re-checking os.access.
    import os

    if not os.access(unwritable_dir, os.W_OK):
        check("output_history_directory: unwritable dir -> ERROR", result_unwritable.status == CheckStatus.ERROR)
    else:
        print("    (skipped unwritable-dir assertion: process can write despite chmod 0o500, e.g. running as root)")
finally:
    unwritable_dir.chmod(0o700)
    shutil.rmtree(tmp_root, ignore_errors=True)

# --- 4. Config file: synthetic paths ---
result_no_config = check_config_file(Path("/nonexistent/path/.vulnscan.toml"))
check("config_file: missing file -> OK (defaults)", result_no_config.status == CheckStatus.OK)
check("config_file: missing file details.exists is False", result_no_config.details["exists"] is False)

tmp_config_dir = Path(tempfile.mkdtemp(prefix="vulnscan-doctor-test-config-"))
good_config = tmp_config_dir / "good.toml"
good_config.write_text('[defaults]\nformat = "json"\ntimeout = 30\n')
result_good_config = check_config_file(good_config)
check("config_file: valid TOML -> OK", result_good_config.status == CheckStatus.OK)
check("config_file: valid TOML reports its keys", result_good_config.details["keys"] == ["format", "timeout"])

bad_config = tmp_config_dir / "bad.toml"
bad_config.write_text("this is [ not valid toml")
result_bad_config = check_config_file(bad_config)
check("config_file: malformed TOML -> ERROR", result_bad_config.status == CheckStatus.ERROR)
shutil.rmtree(tmp_config_dir, ignore_errors=True)

# --- 5. Scanner registry: pure validate_registry against synthetic data ---
class _FakeModule:
    def __init__(self, name):
        self.name = name


consistent_registry = {"dns_scanner": _FakeModule("dns_scanner"), "port_scanner": _FakeModule("port_scanner")}
consistent_order = ["dns_scanner", "port_scanner"]
check(
    "validate_registry: consistent registry -> no problems",
    validate_registry(consistent_registry, consistent_order) == [],
)

order_with_duplicate = ["dns_scanner", "port_scanner", "dns_scanner"]
problems_dup = validate_registry(consistent_registry, order_with_duplicate)
check("validate_registry: duplicate in execution order -> flagged", any("duplicate" in p for p in problems_dup))

order_missing_entry = ["dns_scanner"]  # port_scanner registered but not ordered
problems_missing = validate_registry(consistent_registry, order_missing_entry)
check(
    "validate_registry: registered-but-unordered module -> flagged",
    any("missing from MODULE_EXECUTION_ORDER" in p for p in problems_missing),
)

order_extra_entry = ["dns_scanner", "port_scanner", "ghost_scanner"]
problems_extra = validate_registry(consistent_registry, order_extra_entry)
check(
    "validate_registry: ordered-but-unregistered module -> flagged",
    any("not registered" in p for p in problems_extra),
)

mismatched_registry = {"dns_scanner": _FakeModule("wrong_name")}
problems_mismatch = validate_registry(mismatched_registry, ["dns_scanner"])
check(
    "validate_registry: key/module.name mismatch -> flagged",
    any("maps to a module whose .name is" in p for p in problems_mismatch),
)

# --- 5b. Scanner registry: check_scanner_registry with a fake import_hook ---
result_registry_ok = check_scanner_registry(import_hook=lambda: (consistent_registry, consistent_order))
check("check_scanner_registry: consistent fake registry -> OK", result_registry_ok.status == CheckStatus.OK)

result_registry_bad = check_scanner_registry(import_hook=lambda: (consistent_registry, order_extra_entry))
check("check_scanner_registry: inconsistent fake registry -> ERROR", result_registry_bad.status == CheckStatus.ERROR)


def _raising_hook():
    raise ImportError("simulated missing httpx")


result_registry_import_fail = check_scanner_registry(import_hook=_raising_hook)
check(
    "check_scanner_registry: import failure -> ERROR, not a crash",
    result_registry_import_fail.status == CheckStatus.ERROR,
)

# --- 6. CVE data source: synthetic settings ---
class _FakeSettings:
    NVD_API_KEY = None
    NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    CIRCL_API_BASE_URL = "https://cve.circl.lu/api"


result_no_key = check_cve_data_source(settings_hook=lambda: _FakeSettings())
check("cve_data_source: no NVD_API_KEY -> WARNING (not ERROR)", result_no_key.status == CheckStatus.WARNING)


class _FakeSettingsWithKey(_FakeSettings):
    NVD_API_KEY = "some-real-key"


result_with_key = check_cve_data_source(settings_hook=lambda: _FakeSettingsWithKey())
check("cve_data_source: NVD_API_KEY set -> OK", result_with_key.status == CheckStatus.OK)


def _raising_settings():
    raise RuntimeError("simulated settings load failure")


result_settings_fail = check_cve_data_source(settings_hook=_raising_settings)
check(
    "cve_data_source: settings load failure -> WARNING, not a crash (optional config)",
    result_settings_fail.status == CheckStatus.WARNING,
)

# --- Orchestration: live run_diagnostics() against this real sandbox ---
report = run_diagnostics()
check("run_diagnostics: returns exactly 6 checks", len(report.checks) == 6)
check(
    "run_diagnostics: overall_status is the worst of the six",
    report.overall_status == max((c.status for c in report.checks), key=lambda s: [CheckStatus.OK, CheckStatus.WARNING, CheckStatus.ERROR].index(s)),
)
print(f"\n    (live) run_diagnostics overall_status={report.overall_status}")
for c in report.checks:
    print(f"    (live) [{c.status}] {c.name}: {c.summary}")

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
