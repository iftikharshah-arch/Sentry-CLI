"""
Config file support for the CLI (Prompt 5 of the CLI-expansion task
brief).

Reads ~/.vulnscan.toml (or an explicit path) so a user doesn't have to
repeat --format/--timeout/--modules/--exclude-modules on every
invocation. Uses stdlib `tomllib` (Python 3.11+, matches this
project's `requires-python`) -- no new dependency, nothing to add to
pyproject.toml.

Ownership boundary: this module only *loads and returns a dict*. It
does not touch typer, does not read sys.argv, and does not decide how
CLI flags and config values are merged -- that resolution has to live
in main.py's scan(), because only main.py knows which options the user
actually passed on the command line vs. which are typer defaults. See
the handoff for the exact main.py diff and the precedence rule.

No app.db/app.api/SQLAlchemy/FastAPI imports here, consistent with the
rest of app/cli/.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

DEFAULT_CONFIG_PATH = Path.home() / ".vulnscan.toml"

# The exact TOML schema this loader supports. Every key is optional;
# an empty or missing file is not an error (see load_config's
# docstring) -- the CLI must work with zero config.
#
#   # ~/.vulnscan.toml
#   [defaults]
#   format = "json"            # str -- must be a name in FORMATTER_REGISTRY
#                               #   (this module does NOT validate that;
#                               #   see KNOWN LIMITATIONS in the handoff)
#   timeout = 60.0              # float/int -- per-module timeout, seconds
#   profile = "standard"        # optional built-in scan profile
#   include_modules = ["port_scan", "tls_audit"]   # list[str], optional
#   exclude_modules = ["subdomain_enum"]           # list[str], optional
#
# include_modules/exclude_modules being simultaneously non-empty is a
# conflict per Prompt 4's resolve_modules() contract; this loader does
# not adjudicate that here -- it's a straight passthrough of whatever
# the file contains, and resolve_modules() (or main.py, if it merges
# config with CLI flags before calling resolve_modules()) is where
# that conflict actually gets raised. Keeping the two concerns apart
# means this file doesn't need to import module_selection.py at all.


class ConfigError(Exception):
    """Raised for a config file that exists but can't be parsed.

    Deliberately a plain, catchable exception rather than letting
    tomllib.TOMLDecodeError leak out raw -- main.py can catch this and
    print a clean typer.echo(..., err=True) + typer.Exit(code=2)
    instead of dumping a traceback at the user for what is, ultimately,
    a typo in a config file.
    """


def load_config(path: Path | None = None) -> dict:
    """Load CLI defaults from a TOML config file.

    Args:
        path: Explicit config file path (e.g. from a --config flag).
            If None, uses DEFAULT_CONFIG_PATH (~/.vulnscan.toml).

    Returns:
        The parsed TOML as a dict, unwrapped from its `[defaults]`
        table (so callers get {"format": ..., "timeout": ...} directly,
        not {"defaults": {"format": ..., ...}}). If the file doesn't
        exist, returns {} -- a missing config file is the expected
        common case (most users will never create one) and must not
        be an error.

    Raises:
        ConfigError: the file exists but isn't valid TOML. This is
            deliberately NOT silently swallowed into {} -- a malformed
            config file that gets silently ignored means the user's
            settings quietly stop applying with no signal why, which
            is worse than a crash. Fail loudly and specifically here;
            let main.py decide how to present that to the user.
    """
    target = path if path is not None else DEFAULT_CONFIG_PATH

    if not target.exists():
        return {}

    try:
        raw_bytes = target.read_bytes()
    except OSError as exc:
        # Distinguish "file doesn't exist" (handled above, not an
        # error) from "file exists but unreadable" (permissions, etc.)
        # -- the latter is still surfaced as a ConfigError rather than
        # silently returning {}, for the same reason malformed TOML is.
        raise ConfigError(f"Could not read config file {target}: {exc}") from exc

    try:
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Malformed TOML in {target}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ConfigError(f"Config file {target} is not valid UTF-8: {exc}") from exc

    # Everything lives under a [defaults] table so the schema has room
    # to grow (e.g. a future [profiles.staging] section) without
    # colliding with top-level keys. Unwrap it here so downstream
    # callers (main.py) work with a flat dict of option names.
    return parsed.get("defaults", {})
