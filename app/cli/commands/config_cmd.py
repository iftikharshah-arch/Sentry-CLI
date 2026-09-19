"""Read-only CLI configuration inspection and validation commands."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from app.cli.config import DEFAULT_CONFIG_PATH, ConfigError, load_config
from app.cli.formatters.registry import FORMATTER_REGISTRY
from app.core.redaction import redact
from app.engine.profile_resolution import ProfileError, get_profile
from app.engine.scanners.registry import MODULE_EXECUTION_ORDER

config_app = typer.Typer(help="Inspect and validate vulnscan configuration.")


def validate_values(values: dict) -> list[str]:
    errors: list[str] = []
    if values.get("format") not in (None, *FORMATTER_REGISTRY):
        errors.append(f"unknown output format: {values['format']!r}")
    if values.get("timeout") is not None:
        try:
            if float(values["timeout"]) <= 0:
                raise ValueError
        except (TypeError, ValueError):
            errors.append("timeout must be a positive number")
    include = values.get("include_modules") or []
    exclude = values.get("exclude_modules") or []
    if include and exclude:
        errors.append("include_modules and exclude_modules cannot both be set")
    unknown = sorted((set(include) | set(exclude)) - set(MODULE_EXECUTION_ORDER))
    if unknown:
        errors.append(f"unknown module(s): {', '.join(unknown)}")
    if values.get("profile"):
        if include or exclude:
            errors.append("profile cannot be combined with include_modules or exclude_modules")
        try:
            get_profile(str(values["profile"]), MODULE_EXECUTION_ORDER)
        except ProfileError as exc:
            errors.append(str(exc))
    return errors


def _loaded(path: Path | None) -> tuple[Path, dict]:
    target = path or DEFAULT_CONFIG_PATH
    return target, load_config(target)


@config_app.command("path")
def show_path() -> None:
    """Print the default configuration path."""
    typer.echo(DEFAULT_CONFIG_PATH)


@config_app.command("show")
def show(path: Path | None = typer.Option(None, "--config")) -> None:
    """Print effective file defaults with secrets redacted."""
    try:
        target, values = _loaded(path)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)
    typer.echo(json.dumps({"path": str(target), "exists": target.exists(), "defaults": redact(values)}, indent=2))


@config_app.command("validate")
def validate(path: Path | None = typer.Option(None, "--config")) -> None:
    """Validate configuration values without running a scan."""
    try:
        target, values = _loaded(path)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)
    errors = validate_values(values)
    if errors:
        for error in errors:
            typer.echo(f"ERROR: {error}", err=True)
        raise typer.Exit(code=2)
    typer.echo(f"Configuration valid: {target}")
