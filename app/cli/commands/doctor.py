"""Typer-facing rendering for the dependency-free doctor core."""

import json
from dataclasses import asdict

import typer

from app.cli.commands.doctor_core import CheckStatus, run_diagnostics


def doctor(json_output: bool = typer.Option(False, "--json", help="Emit structured JSON.")) -> None:
    report = run_diagnostics()
    if json_output:
        typer.echo(json.dumps(asdict(report), indent=2, default=str))
    else:
        typer.echo(f"vulnscan doctor: {report.overall_status}")
        for check in report.checks:
            typer.echo(f"[{check.status}] {check.name}: {check.summary}")
    raise typer.Exit(code=1 if report.overall_status == CheckStatus.ERROR else 0)
