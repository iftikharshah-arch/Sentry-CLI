"""
Compact sanity-check script for app/engine/scan_profiles.py -- per
EFFICIENCY RULES, a handful of sharp assertions, not a pytest suite,
not wired into tests/. Run directly:

    python3 test_scan_profiles_manual.py

This is the one place allowed to cross-check profile module keys
against the real app.engine.scanners.registry.py -- scan_profiles.py
itself deliberately does NOT import registry.py (see its own
docstring's Isolation section).
"""

from app.engine.scan_profiles import BUILTIN_PROFILES
import ast
from pathlib import Path


def _registry_order() -> list[str]:
    tree = ast.parse(Path("app/engine/scanners/registry.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", None) == "MODULE_EXECUTION_ORDER":
            return [item.value for item in node.value.elts]
    raise AssertionError("MODULE_EXECUTION_ORDER not found")


MODULE_EXECUTION_ORDER = _registry_order()

PASS = 0
FAIL = 0


def check(label: str, condition: bool) -> None:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  OK   {label}")
    else:
        FAIL += 1
        print(f"  FAIL {label}")


def main() -> None:
    expected_keys = {"safe", "standard", "web", "network", "ci", "full"}
    check("exactly the 6 required profile keys are present", set(BUILTIN_PROFILES.keys()) == expected_keys)

    registered = set(MODULE_EXECUTION_ORDER)
    all_module_refs_valid = all(
        module in registered
        for profile in BUILTIN_PROFILES.values()
        for module in profile.modules
    )
    check(
        f"every module referenced across all 6 profiles is a real registered module ({len(registered)} registered)",
        all_module_refs_valid,
    )

    dict_key_matches_name_field = all(key == profile.name for key, profile in BUILTIN_PROFILES.items())
    check("each profile's .name field matches its BUILTIN_PROFILES dict key", dict_key_matches_name_field)

    no_empty_modules = all(len(profile.modules) > 0 for profile in BUILTIN_PROFILES.values())
    check("no profile has an empty modules tuple", no_empty_modules)

    no_duplicate_modules = all(len(profile.modules) == len(set(profile.modules)) for profile in BUILTIN_PROFILES.values())
    check("no profile lists the same module twice", no_duplicate_modules)

    valid_port_modes = {"fast", "standard", "thorough", None}
    port_modes_valid = all(profile.port_scan_mode in valid_port_modes for profile in BUILTIN_PROFILES.values())
    check("every port_scan_mode is one of fast/standard/thorough/None", port_modes_valid)

    port_mode_consistency = all(
        (profile.port_scan_mode is None) == ("port_scanner" not in profile.modules)
        for profile in BUILTIN_PROFILES.values()
    )
    check(
        "port_scan_mode is None if-and-only-if port_scanner isn't in that profile's modules",
        port_mode_consistency,
    )

    timeouts_positive = all(profile.module_timeout_seconds > 0 for profile in BUILTIN_PROFILES.values())
    check("every module_timeout_seconds is a positive number", timeouts_positive)

    rates_valid = all(
        profile.requests_per_second is None or profile.requests_per_second > 0
        for profile in BUILTIN_PROFILES.values()
    )
    check("every requests_per_second is None or a positive number", rates_valid)

    safety_descriptions_present = all(
        isinstance(profile.safety_description, str) and len(profile.safety_description) > 20
        for profile in BUILTIN_PROFILES.values()
    )
    check("every profile has a non-trivial safety_description", safety_descriptions_present)

    # Escalating scope sanity check: safe subset of standard, and full contains everyone else.
    safe_subset_of_standard = set(BUILTIN_PROFILES["safe"].modules) <= set(BUILTIN_PROFILES["standard"].modules)
    check("safe's modules are a subset of standard's modules", safe_subset_of_standard)

    full_is_superset = all(
        set(profile.modules) <= set(BUILTIN_PROFILES["full"].modules)
        for key, profile in BUILTIN_PROFILES.items()
        if key != "full"
    )
    check("full's modules are a superset of every other profile's modules", full_is_superset)

    print(f"\n{PASS} passed, {FAIL} failed")
    if FAIL:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
