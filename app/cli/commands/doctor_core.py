"""
Pure logic backing the future `vulnscan doctor` command.

Zero non-stdlib top-level imports, same rationale as history_core.py /
compare_core.py / version.py: testable even in a sandbox where the
`cli` optional-dependency group (typer/rich) -- or even the engine's
own httpx/dnspython/pydantic -- isn't installed. That property matters
more here than in any other `*_core.py` file, because "some of this
project's declared dependencies aren't actually importable" is itself
one of the things `doctor` exists to detect; a diagnostic tool that
can't run BECAUSE of the exact problem it's meant to report on would
defeat its own purpose. Every check below is independently wrapped so
one missing/broken dependency degrades that one check to an ERROR
result rather than crashing the whole report.

app/cli/commands/doctor.py (not part of this task -- the CLI command
and formatter are being added separately) is expected to be the thin
typer wrapper around `run_diagnostics()`, matching how history.py/
compare.py wrap this file's siblings.

NO NETWORK CALLS, ANYWHERE IN THIS FILE. This is a binding constraint,
not an aspiration: every check here inspects the interpreter, the
filesystem, already-imported Python objects, or already-parsed local
config/env values. In particular:
  - the CVE-data-source check reads Settings() fields (env vars / .env
    file) and reports whether NVD_API_KEY/NVD_API_BASE_URL/
    CIRCL_API_BASE_URL are *configured* -- it never sends a request to
    validate that a configured URL/key actually works;
  - the dependency-import check imports packages to confirm they're
    importable, which is process-local (no socket, no DNS, no HTTP);
  - the scanner-registry check imports app.engine.scanners.registry
    (and therefore every concrete scanner module) purely to inspect
    module objects/attributes -- importing a scanner module never
    itself opens a connection; only calling a module's async run()
    does, and doctor never calls run() on anything.
This file must never gain an httpx/socket/dns.resolver import.

Design: six independent check functions, one per diagnostic area,
each returning a `DiagnosticCheck`. `run_diagnostics()` runs all six
and wraps them in a `DoctorReport` with an aggregate `overall_status`
(the worst of the six). Every check function also takes its inputs as
parameters with sensible defaults (a path, a dict, an import hook)
so each is unit-testable against synthetic data without touching the
real filesystem/environment/package set -- same testability pattern
`history_core.py`'s functions use with their `history_dir` parameter.
"""

from __future__ import annotations

import importlib
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any, Callable

# Matches pyproject.toml's `requires-python = ">=3.11"`. Kept as a
# tuple constant (not re-parsed from pyproject.toml at runtime) since
# doctor is checking the INTERPRETER ACTUALLY RUNNING it right now --
# that's a fact about sys.version_info, not about the source tree.
MIN_PYTHON_VERSION = (3, 11)

# (import name, distribution name, why it's required). Import name is
# what `import X` uses; distribution name is what `pip install` /
# importlib.metadata.version() uses -- these differ for dnspython
# (imports as `dns`) so both are tracked explicitly rather than
# assumed equal.
REQUIRED_DEPENDENCIES: tuple[tuple[str, str, str], ...] = (
    ("httpx", "httpx", "engine: all HTTP-based scanner modules"),
    ("dns", "dnspython", "engine: dns_scanner and DNS resolution helpers"),
    ("pydantic", "pydantic", "engine: Settings, FindingCandidate-adjacent validation"),
    ("pydantic_settings", "pydantic-settings", "engine: environment-backed application settings"),
    ("typer", "typer", "cli: command-line interface framework"),
    ("rich", "rich", "cli: terminal output formatting"),
)

# Same default as app/cli/commands/history_core.py's DEFAULT_HISTORY_DIR
# -- deliberately not imported from there, to keep this file's
# zero-non-stdlib-imports property independent of that file's own
# import graph staying trivial forever. Kept identical by convention;
# a test asserts the two stay in sync (see the compact test script).
DEFAULT_HISTORY_DIR = Path.home() / ".vulnscan" / "history"

# Same default as app/cli/config.py's DEFAULT_CONFIG_PATH, not imported
# for the same reason as DEFAULT_HISTORY_DIR above.
DEFAULT_CONFIG_PATH = Path.home() / ".vulnscan.toml"


class CheckStatus(StrEnum):
    OK = "ok"
    WARNING = "warning"
    ERROR = "error"


# Ordering used to compute DoctorReport.overall_status as "the worst
# status any single check reported" -- higher index wins.
_STATUS_SEVERITY = [CheckStatus.OK, CheckStatus.WARNING, CheckStatus.ERROR]


@dataclass
class DiagnosticCheck:
    """One diagnostic area's result. `details` is a small, JSON-safe
    dict of supporting facts (versions found, paths checked, etc.) --
    the future formatter renders this; this module never prints
    anything itself."""

    name: str
    status: CheckStatus
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class DoctorReport:
    generated_at: str  # ISO-8601 UTC, e.g. "2026-08-26T12:00:00+00:00"
    checks: list[DiagnosticCheck]
    overall_status: CheckStatus


def _overall_status(checks: list[DiagnosticCheck]) -> CheckStatus:
    if not checks:
        return CheckStatus.OK
    return max(checks, key=lambda c: _STATUS_SEVERITY.index(c.status)).status


# --------------------------------------------------------------------
# 1. Python version
# --------------------------------------------------------------------


def check_python_version(version_info: tuple[int, int, int] | None = None) -> DiagnosticCheck:
    """`version_info` defaults to the real interpreter's
    `sys.version_info[:3]`; parameterized so this is testable against
    a synthetic version without needing multiple real interpreters."""
    actual = version_info if version_info is not None else tuple(sys.version_info[:3])
    major, minor = actual[0], actual[1]
    version_str = ".".join(str(part) for part in actual)
    min_str = ".".join(str(part) for part in MIN_PYTHON_VERSION)

    if (major, minor) >= MIN_PYTHON_VERSION:
        return DiagnosticCheck(
            name="python_version",
            status=CheckStatus.OK,
            summary=f"Python {version_str} meets the minimum supported version ({min_str}+).",
            details={"version": version_str, "minimum_required": min_str},
        )
    return DiagnosticCheck(
        name="python_version",
        status=CheckStatus.ERROR,
        summary=f"Python {version_str} is older than the minimum supported version ({min_str}+).",
        details={"version": version_str, "minimum_required": min_str},
    )


# --------------------------------------------------------------------
# 2. Required dependency imports
# --------------------------------------------------------------------


def check_required_dependencies(
    dependencies: tuple[tuple[str, str, str], ...] = REQUIRED_DEPENDENCIES,
    importer: Callable[[str], Any] = importlib.import_module,
) -> DiagnosticCheck:
    """Attempts to import each of `dependencies`. `importer` is a
    parameter (defaulting to the real `importlib.import_module`) so
    this is testable with a fake importer that raises for a chosen
    package name, without needing to actually uninstall anything."""
    from importlib import metadata as importlib_metadata

    missing: list[str] = []
    found: dict[str, str] = {}
    for import_name, distribution_name, _reason in dependencies:
        try:
            importer(import_name)
        except ImportError:
            missing.append(distribution_name)
            continue
        try:
            found[distribution_name] = importlib_metadata.version(distribution_name)
        except importlib_metadata.PackageNotFoundError:
            # Importable but no installed-distribution metadata -- e.g.
            # a vendored/dev checkout on sys.path without a real pip
            # install. Not an error: the import itself succeeded,
            # which is what this check actually verifies.
            found[distribution_name] = "unknown (no distribution metadata)"

    if not missing:
        return DiagnosticCheck(
            name="required_dependencies",
            status=CheckStatus.OK,
            summary=f"All {len(dependencies)} required dependencies are importable.",
            details={"versions": found},
        )
    return DiagnosticCheck(
        name="required_dependencies",
        status=CheckStatus.ERROR,
        summary=f"{len(missing)} required dependency(ies) could not be imported: {', '.join(missing)}.",
        details={"versions": found, "missing": missing},
    )


# --------------------------------------------------------------------
# 3. Writable output/history directory
# --------------------------------------------------------------------


def check_output_history_directory(history_dir: Path = DEFAULT_HISTORY_DIR) -> DiagnosticCheck:
    """Confirms `history_dir` exists (creating it if needed, mirroring
    what `vulnscan scan --save` and `vulnscan batch` already do at
    main.py's own `history_dir.mkdir(parents=True, exist_ok=True)` /
    `output_dir.mkdir(parents=True, exist_ok=True)` call sites) and is
    actually writable, by writing and then removing a small uniquely-
    named probe file -- existence + POSIX permission bits alone can be
    misleading (e.g. a directory can exist and look writable by mode
    bits while still being on a read-only mount), so this performs the
    real write.
    """
    try:
        history_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return DiagnosticCheck(
            name="output_history_directory",
            status=CheckStatus.ERROR,
            summary=f"Could not create {history_dir}: {exc}",
            details={"path": str(history_dir)},
        )

    try:
        with tempfile.NamedTemporaryFile(dir=history_dir, prefix=".vulnscan-doctor-probe-", delete=False) as handle:
            probe_path = Path(handle.name)
            handle.write(b"doctor-probe")
        probe_path.unlink()
    except OSError as exc:
        return DiagnosticCheck(
            name="output_history_directory",
            status=CheckStatus.ERROR,
            summary=f"{history_dir} exists but is not writable: {exc}",
            details={"path": str(history_dir)},
        )

    return DiagnosticCheck(
        name="output_history_directory",
        status=CheckStatus.OK,
        summary=f"{history_dir} exists and is writable.",
        details={"path": str(history_dir)},
    )


# --------------------------------------------------------------------
# 4. Configuration-file parse status
# --------------------------------------------------------------------


def check_config_file(config_path: Path = DEFAULT_CONFIG_PATH) -> DiagnosticCheck:
    """Delegates to app.cli.config.load_config for the actual TOML
    parsing (single source of truth for that logic -- this function
    does not re-implement config parsing), imported lazily inside the
    function body so a broken/missing config.py degrades this one
    check to an ERROR rather than breaking every other check's import
    at module load time.

    Three outcomes, matching load_config's own documented contract:
      - file doesn't exist -> OK ("no config file, using defaults" is
        the expected common case, per config.py's own docstring).
      - file exists and parses -> OK, with the top-level keys found.
      - file exists but is malformed -> ERROR, with config.py's own
        ConfigError message (already specific: bad TOML syntax vs.
        unreadable file vs. non-UTF-8).
    """
    try:
        from app.cli.config import ConfigError, load_config
    except ImportError as exc:
        return DiagnosticCheck(
            name="config_file",
            status=CheckStatus.ERROR,
            summary=f"Could not load the config-parsing module itself: {exc}",
            details={"path": str(config_path)},
        )

    if not config_path.exists():
        return DiagnosticCheck(
            name="config_file",
            status=CheckStatus.OK,
            summary=f"No config file at {config_path}; using built-in defaults.",
            details={"path": str(config_path), "exists": False},
        )

    try:
        parsed = load_config(config_path)
    except ConfigError as exc:
        return DiagnosticCheck(
            name="config_file",
            status=CheckStatus.ERROR,
            summary=str(exc),
            details={"path": str(config_path), "exists": True},
        )

    return DiagnosticCheck(
        name="config_file",
        status=CheckStatus.OK,
        summary=f"{config_path} parsed successfully with {len(parsed)} default(s) set.",
        details={"path": str(config_path), "exists": True, "keys": sorted(parsed.keys())},
    )


# --------------------------------------------------------------------
# 5. Scanner registry consistency
# --------------------------------------------------------------------


def validate_registry(registry: dict[str, Any], execution_order: list[str]) -> list[str]:
    """Pure validation over already-loaded registry data -- no import
    inside this function, so it's directly unit-testable against a
    synthetic registry/order pair without touching the real 23+
    scanner modules. Returns a list of human-readable problem
    descriptions; an empty list means the registry is internally
    consistent.

    Checks:
      - no duplicate entries in execution_order
      - REGISTRY's key set and execution_order's value set are
        identical (nothing registered-but-unordered, nothing
        ordered-but-unregistered)
      - every registered module object exposes a `.name` attribute
        equal to the dict key it's registered under (the key IS the
        module's own claimed identity elsewhere -- see base.py's
        ScannerModule.name docstring -- so a mismatch here means the
        registry and the module disagree about the module's name)
    """
    problems: list[str] = []

    seen: set[str] = set()
    duplicates: set[str] = set()
    for name in execution_order:
        if name in seen:
            duplicates.add(name)
        seen.add(name)
    if duplicates:
        problems.append(f"MODULE_EXECUTION_ORDER has duplicate entries: {sorted(duplicates)}")

    registry_keys = set(registry.keys())
    order_keys = set(execution_order)
    only_in_registry = registry_keys - order_keys
    only_in_order = order_keys - registry_keys
    if only_in_registry:
        problems.append(f"Registered but missing from MODULE_EXECUTION_ORDER: {sorted(only_in_registry)}")
    if only_in_order:
        problems.append(f"In MODULE_EXECUTION_ORDER but not registered: {sorted(only_in_order)}")

    for key, module in registry.items():
        module_name = getattr(module, "name", None)
        if module_name != key:
            problems.append(f"Registry key {key!r} maps to a module whose .name is {module_name!r}")

    return problems


def check_scanner_registry(
    import_hook: Callable[[], tuple[dict[str, Any], list[str]]] | None = None,
) -> DiagnosticCheck:
    """Imports app.engine.scanners.registry (pulling in every concrete
    scanner module transitively) and runs `validate_registry` over the
    real REGISTRY/MODULE_EXECUTION_ORDER. `import_hook`, when given,
    replaces the real import entirely -- used by the test script to
    exercise this function's ERROR/OK branches against a synthetic
    (registry, execution_order) pair without importing the real,
    heavy, httpx/dnspython/pydantic-dependent registry module.

    Importing pulls in every scanner module's own top-level imports,
    which include httpx/dnspython -- if `required_dependencies` above
    already reported those as missing, this check will independently
    fail too (ImportError caught below), which is intentional
    redundancy: `doctor` should never crash outright just because one
    area is broken, even if that breakage cascades into a second
    check's failure.
    """
    try:
        if import_hook is not None:
            registry, execution_order = import_hook()
        else:
            from app.engine.scanners.registry import MODULE_EXECUTION_ORDER, REGISTRY

            registry, execution_order = REGISTRY, MODULE_EXECUTION_ORDER
    except Exception as exc:  # noqa: BLE001 -- any import-time failure here is a diagnostic result, not a crash
        return DiagnosticCheck(
            name="scanner_registry",
            status=CheckStatus.ERROR,
            summary=f"Could not import the scanner registry: {exc}",
            details={},
        )

    problems = validate_registry(registry, execution_order)
    if not problems:
        return DiagnosticCheck(
            name="scanner_registry",
            status=CheckStatus.OK,
            summary=f"{len(registry)} scanner module(s) registered and consistent with execution order.",
            details={"module_count": len(registry), "modules": list(execution_order)},
        )
    return DiagnosticCheck(
        name="scanner_registry",
        status=CheckStatus.ERROR,
        summary=f"Scanner registry has {len(problems)} consistency problem(s).",
        details={"module_count": len(registry), "problems": problems},
    )


# --------------------------------------------------------------------
# 6. Optional CVE data-source configuration
# --------------------------------------------------------------------


def check_cve_data_source(
    settings_hook: Callable[[], Any] | None = None,
) -> DiagnosticCheck:
    """Reports whether NVD_API_KEY / NVD_API_BASE_URL / CIRCL_API_BASE_URL
    (app/config/settings.py's "External CVE data sources" section) are
    configured. This is explicitly OPTIONAL configuration -- an unset
    NVD_API_KEY is the documented, working default (anonymous/
    lower-rate-limit NVD access), not a misconfiguration -- so the
    worst status this check can return for a missing key is WARNING,
    never ERROR. It never validates that a configured URL/key actually
    works: doing that would require a real HTTP request, which this
    file must never make (see module docstring).

    `settings_hook`, when given, replaces `get_settings()` entirely --
    used for testing against a synthetic settings object without
    needing pydantic installed or real env vars set.
    """
    try:
        if settings_hook is not None:
            settings = settings_hook()
        else:
            from app.config.settings import get_settings

            settings = get_settings()
    except Exception as exc:  # noqa: BLE001 -- settings load failure is a diagnostic result, not a crash
        return DiagnosticCheck(
            name="cve_data_source",
            status=CheckStatus.WARNING,
            summary=f"Could not load application settings to check CVE data-source configuration: {exc}",
            details={},
        )

    nvd_key_set = bool(getattr(settings, "NVD_API_KEY", None))
    nvd_base_url = getattr(settings, "NVD_API_BASE_URL", None)
    circl_base_url = getattr(settings, "CIRCL_API_BASE_URL", None)

    details = {
        "nvd_api_base_url": nvd_base_url,
        "nvd_api_key_configured": nvd_key_set,
        "circl_api_base_url": circl_base_url,
    }

    if nvd_key_set:
        return DiagnosticCheck(
            name="cve_data_source",
            status=CheckStatus.OK,
            summary="NVD_API_KEY is configured; NVD lookups will use the higher authenticated rate limit.",
            details=details,
        )
    return DiagnosticCheck(
        name="cve_data_source",
        status=CheckStatus.WARNING,
        summary=(
            "NVD_API_KEY is not set; NVD lookups will use the lower unauthenticated rate limit. "
            "This is a supported, working configuration, not an error."
        ),
        details=details,
    )


# --------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------

_ALL_CHECKS: tuple[Callable[[], DiagnosticCheck], ...] = (
    check_python_version,
    check_required_dependencies,
    check_output_history_directory,
    check_config_file,
    check_scanner_registry,
    check_cve_data_source,
)


def run_diagnostics() -> DoctorReport:
    """Runs every check with its real (non-test) inputs and returns
    the aggregate report. Each check function already catches its own
    exceptions internally and converts them to an ERROR/WARNING
    DiagnosticCheck, so no try/except is needed here -- a check
    raising uncaught here would itself be a bug in that check
    function, not an expected runtime condition.
    """
    checks = [check() for check in _ALL_CHECKS]
    return DoctorReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        checks=checks,
        overall_status=_overall_status(checks),
    )
