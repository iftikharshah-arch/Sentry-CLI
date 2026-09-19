"""
Pure logic backing `vulnscan history list` / `vulnscan history show`.

Deliberately has zero non-stdlib imports (no typer, no rich) so it can
be imported and unit-tested even in a sandbox where the `cli` optional
dependency group isn't installed -- see HANDOFF_cli_history_and_compare.md
for why that split exists. app/cli/commands/history.py is the thin
typer wrapper around these functions; it should never grow logic of
its own beyond argument parsing and printing.

Saved-scan file format (also documented in the handoff, since main.py's
--save flag must match this exactly):
    ~/.vulnscan/history/<timestamp>_<sanitized-target>.json
where <timestamp> is `HISTORY_TIMESTAMP_FORMAT`
("%Y%m%dT%H%M%SZ", UTC, colon-free so it's a valid filename on every
OS) and <sanitized-target> is the target string with every character
outside [A-Za-z0-9.-] replaced by "_". Using this timestamp format
first in the filename means a plain lexicographic sort of filenames is
also a chronological sort -- `list_scans` relies on that instead of
re-parsing every file just to order them.

The saved JSON is always the JSONFormatter's output regardless of what
--format the user asked for on screen (see main.py diff in the
handoff) -- one stable, parseable shape for history/compare to depend
on, matching json_formatter.py's SCHEMA_VERSION.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_HISTORY_DIR = Path.home() / ".vulnscan" / "history"
HISTORY_TIMESTAMP_FORMAT = "%Y%m%dT%H%M%SZ"
_SANITIZE_RE = re.compile(r"[^A-Za-z0-9.\-]")


def sanitize_target(target: str) -> str:
    """Make a target value safe to embed in a filename."""
    return _SANITIZE_RE.sub("_", target)


def build_history_filename(target: str, when: datetime | None = None) -> str:
    """The exact filename `--save` should write to (see module docstring).

    `when` defaults to now (UTC) -- exposed as a parameter purely so
    this is testable without mocking the clock.
    """
    when = when or datetime.now(timezone.utc)
    return f"{when.strftime(HISTORY_TIMESTAMP_FORMAT)}_{sanitize_target(target)}.json"


class HistoryEntryError(Exception):
    """Raised by `resolve_history_path`/`show_scan` for a bad identifier.

    A single exception type (rather than reusing bare FileNotFoundError/
    IndexError) so the typer wrapper can catch one thing and print a
    clean message instead of a traceback, per the assignment's
    "malformed input -> clear error, not a crash" rule used elsewhere
    in this CLI (see app/cli/config.py's handoff for the same pattern).
    """


def _history_files(history_dir: Path) -> list[Path]:
    """Every saved-scan file in `history_dir`, newest first.

    A missing directory is not an error -- it just means "no history
    yet", so callers get an empty list back, matching the assignment's
    "missing/empty history directory -> empty list, not an error" rule.
    """
    if not history_dir.exists():
        return []
    return sorted(history_dir.glob("*.json"), reverse=True)


def _valid_history_files(history_dir: Path) -> list[tuple[Path, dict]]:
    """`_history_files`, filtered to files that actually parse as a
    JSON object, paired with their parsed content.

    Used by BOTH `list_scans` and `resolve_history_path` so that the
    index numbers `list` prints are exactly the indices `show`
    accepts. Filtering independently in each function was tried first
    and is wrong: a corrupt file sorts into the list by filename same
    as any other, so `list`'s displayed index N and `show`'s N-th
    element of the raw glob() can silently disagree the moment any
    file fails to parse -- caught by this file's own manual smoke
    test, not by inspection.
    """
    valid = []
    for path in _history_files(history_dir):
        try:
            data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        valid.append((path, data))
    return valid


def list_scans(history_dir: Path = DEFAULT_HISTORY_DIR) -> list[dict]:
    """Metadata for every saved scan, newest first.

    Each entry: index (usable with `show`), filename, timestamp,
    target, highest_severity. A file that isn't valid JSON (or isn't
    shaped like a CLIScanResult) is skipped rather than raising -- one
    corrupt history entry shouldn't take down `history list` for every
    other entry. Index numbering skips corrupt entries too (see
    `_valid_history_files`), so these indices are exactly what `show`
    expects.
    """
    return [
        {
            "index": index,
            "filename": path.name,
            "timestamp": data.get("started_at"),
            "target": data.get("target_value"),
            "highest_severity": data.get("highest_severity"),
        }
        for index, (path, data) in enumerate(_valid_history_files(history_dir))
    ]


def resolve_history_path(identifier: str, history_dir: Path = DEFAULT_HISTORY_DIR) -> Path:
    """Resolve a `history show` identifier to a file path.

    `identifier` is either a plain non-negative integer -- an index
    from `history list`'s current output, i.e. positional among
    _history_files() newest-first -- or a filename (with or without
    the trailing .json), matched literally inside `history_dir`. Index
    lookups are deliberately not stable across saves/deletes; that's
    fine for an interactive "list then show" workflow and is called
    out in the `show` command's help text.
    """
    if identifier.isdigit():
        valid = _valid_history_files(history_dir)
        idx = int(identifier)
        if idx >= len(valid):
            raise HistoryEntryError(
                f"No history entry at index {idx} ({len(valid)} saved scan(s) found)."
            )
        return valid[idx][0]

    filename = identifier if identifier.endswith(".json") else f"{identifier}.json"
    path = history_dir / filename
    # Guard against path traversal via a crafted identifier (e.g.
    # "../../etc/passwd") -- resolve and require the result stay
    # inside history_dir before ever reading it.
    resolved = path.resolve()
    try:
        resolved.relative_to(history_dir.resolve())
    except ValueError as exc:
        raise HistoryEntryError(f"Invalid history entry name: {identifier!r}") from exc
    if not resolved.is_file():
        raise HistoryEntryError(f"No history entry named {filename!r} in {history_dir}.")
    return resolved


def show_scan(identifier: str, history_dir: Path = DEFAULT_HISTORY_DIR) -> dict:
    """Load one saved scan's full JSON, by index or filename."""
    path = resolve_history_path(identifier, history_dir)
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise HistoryEntryError(f"{path.name} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise HistoryEntryError(f"{path.name} does not contain a JSON object.")
    return data
