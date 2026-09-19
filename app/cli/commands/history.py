"""
`vulnscan history list` / `vulnscan history show` -- thin typer
wrapper around history_core.py, which owns every actual decision
(file format, sorting, error cases). This file should stay argument
parsing + printing only; add new logic to history_core.py instead so
it stays testable without the `cli` optional-dependency group.

Registered onto the root app in app/cli/main.py via:
    app.add_typer(history_app, name="history")
per this package's own docstring -- not done here, since this file
must not edit main.py itself (see HANDOFF_cli_history_and_compare.md).

NOT VERIFIED by actually running `typer.testing.CliRunner` against
this file: typer isn't installable in this sandbox (no network). The
logic it delegates to (history_core.py) IS verified for real -- see
_manual_test_history_compare.py. This file itself is statically
reviewed only; the gatekeeper should run it through CliRunner once
typer is available, per the assignment's honesty requirement.
"""

from __future__ import annotations

import json
from pathlib import Path

import typer

from app.cli.commands.history_core import DEFAULT_HISTORY_DIR, HistoryEntryError, list_scans, show_scan

history_app = typer.Typer(help="Inspect previously saved scan reports (see `scan --save`).")


@history_app.command("list")
def list_command(
    history_dir: str = typer.Option(
        str(DEFAULT_HISTORY_DIR),
        "--history-dir",
        help="Directory saved scans are read from.",
    ),
) -> None:
    """List saved scans, newest first."""
    entries = list_scans(Path(history_dir))
    if not entries:
        typer.echo("No saved scans.")
        return
    for entry in entries:
        severity = entry["highest_severity"] or "none"
        typer.echo(f"[{entry['index']}] {entry['timestamp']}  {entry['target']}  ({severity})")


@history_app.command("show")
def show_command(
    identifier: str = typer.Argument(
        ..., help="Index from `history list`, or a saved scan's filename (with or without .json)."
    ),
    history_dir: str = typer.Option(
        str(DEFAULT_HISTORY_DIR),
        "--history-dir",
        help="Directory saved scans are read from.",
    ),
) -> None:
    """Print one saved scan's full JSON report."""
    try:
        data = show_scan(identifier, Path(history_dir))
    except HistoryEntryError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(data, indent=2))
