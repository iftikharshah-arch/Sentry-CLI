"""
Version-reading logic for `vulnscan --version`.

Deliberately zero non-stdlib imports (importlib.metadata and tomllib
are both stdlib, 3.11+) so this is testable without typer/rich
installed, same rationale as app/cli/commands/history_core.py.

Two paths, tried in order:
1. importlib.metadata.version("vulnerability-scanner-backend") --
   this is the "real" answer once the package has actually been
   `pip install`-ed (editable or not): it reads the installed
   distribution's metadata, which pip/setuptools generated from
   pyproject.toml's [project] version at install time. This is
   preferred because it reflects what's *actually installed*, which
   can matter if someone runs an old installed vulnscan against a
   newer checked-out source tree.
2. Falling back to reading pyproject.toml directly with tomllib if (1)
   raises PackageNotFoundError -- covers running `python -m
   app.cli.main` (or this repo's own test/dev flow) straight from a
   source checkout that was never `pip install`-ed at all, e.g. this
   sandbox. Without this fallback, --version would crash with a
   confusing PackageNotFoundError in exactly the situation (an
   uninstalled checkout) where a version flag is arguably most useful
   for a developer to sanity-check what they're running.

Either path is deliberately never hardcoded, so this can't go stale
the way a literal `__version__ = "0.1.0"` string duplicated in two
places would.
"""

from __future__ import annotations

import tomllib
from importlib import metadata
from pathlib import Path

DISTRIBUTION_NAME = "vulnerability-scanner-backend"

# app/cli/version.py -> app/cli -> app -> backend/ (repo root containing
# pyproject.toml). Computed relative to this file, not the process's
# CWD, so `--version` works no matter what directory vulnscan is
# invoked from.
_PYPROJECT_PATH = Path(__file__).resolve().parents[2] / "pyproject.toml"


class VersionUnavailableError(Exception):
    """Raised when neither installed-package metadata nor a readable
    pyproject.toml could produce a version string."""


def get_version(pyproject_path: Path = _PYPROJECT_PATH) -> str:
    """The CLI's version string, preferring installed-package metadata
    and falling back to pyproject.toml for an uninstalled checkout.

    `pyproject_path` is a parameter (not just the module-level
    default) purely so this is testable against a synthetic
    pyproject.toml without touching the real one.
    """
    try:
        return metadata.version(DISTRIBUTION_NAME)
    except metadata.PackageNotFoundError:
        pass

    try:
        with pyproject_path.open("rb") as f:
            data = tomllib.load(f)
    except OSError as exc:
        raise VersionUnavailableError(
            f"Package {DISTRIBUTION_NAME!r} isn't installed, and {pyproject_path} "
            f"couldn't be read either: {exc}"
        ) from exc
    except tomllib.TOMLDecodeError as exc:
        raise VersionUnavailableError(f"{pyproject_path} is not valid TOML: {exc}") from exc

    try:
        return data["project"]["version"]
    except KeyError as exc:
        raise VersionUnavailableError(
            f"{pyproject_path} has no [project].version key."
        ) from exc
