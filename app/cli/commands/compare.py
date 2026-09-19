"""
`vulnscan compare <report1> <report2>` -- thin typer wrapper around
compare_core.py, which owns the actual diff logic and identity-key
choice (see that file's docstring). This file should stay argument
parsing + printing only.

Registered onto the root app in app/cli/main.py via:
    app.add_typer(...)  # or app.command()(compare) -- see handoff
This file does not edit main.py itself (see
HANDOFF_cli_history_and_compare.md).

NOT VERIFIED via typer.testing.CliRunner for the same reason as
history.py: typer isn't installable in this sandbox. compare_core.py's
logic IS verified for real -- see _manual_test_history_compare.py.
"""

from __future__ import annotations

from pathlib import Path

import typer

from app.cli.commands.compare_core import CompareReportError, compare_reports, load_report


def compare(
    report_before: Path = typer.Argument(..., help="Earlier saved scan report (JSON)."),
    report_after: Path = typer.Argument(..., help="Later saved scan report (JSON) to compare against."),
) -> None:
    """Diff two saved scan reports: what's new, what's resolved."""
    try:
        before = load_report(report_before)
        after = load_report(report_after)
    except CompareReportError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    result = compare_reports(before, after)
    new, resolved, unchanged = result["new"], result["resolved"], result["unchanged"]

    typer.echo(f"{len(new)} new, {len(resolved)} resolved, {len(unchanged)} unchanged")

    if new:
        typer.echo("\nNew findings:")
        for finding in new:
            typer.echo(f"  + [{finding.get('severity')}] {finding.get('title')} ({finding.get('affected_url')})")

    if resolved:
        typer.echo("\nResolved findings:")
        for finding in resolved:
            typer.echo(f"  - [{finding.get('severity')}] {finding.get('title')} ({finding.get('affected_url')})")
