"""
CLI entrypoint.

Wires together `validate_target_submission`
(app.engine.security.target_validation -- the exact function both API
routes use, so target validation/SSRF protection is not reimplemented
here), `run_scan` (app.engine.runner), and this package's own
OutputFormatter registry, plus everything built on top of that scaffold
during the CLI-expansion phase (gatekeeper-integrated -- see
HANDOFF_cli_integration.md for what came from where):

  - `--modules` / `--exclude-modules` (app.cli.module_selection) --
    resolved once via `resolve_modules` into the set of modules to
    run, then passed through to `run_scan` as `modules_to_run` (Prompt
    8): true skip-before-run, not post-hoc filtering -- an excluded
    module sends zero requests and is never invoked. See that
    module's docstring and `app/engine/runner.py`'s `run_scan`
    docstring for the exact semantics, including what a later,
    dependent module sees in `context.prior_results` for a module
    that was excluded. (HANDOFF_cli_integration.md's "runner.py
    question" section describes the earlier post-hoc design this
    replaced, for history.)
  - `--fail-on` (app.cli.exit_codes) -- CI-friendly exit code based on
    highest finding severity, with a distinct exit code when every
    module failed to run at all.
  - `--config` (app.cli.config) -- ~/.vulnscan.toml defaults for
    format/timeout/include_modules/exclude_modules. Explicit CLI flags
    always win over the config file.
  - `--save` (app.cli.commands.history_core) -- persist this scan's
    JSON report to ~/.vulnscan/history/, regardless of --format.
  - `history` / `compare` subcommands (app.cli.commands.history,
    app.cli.commands.compare) -- inspect and diff saved reports.
    `compare` prefers stable finding fingerprints (app.cli.fingerprint)
    when both reports have them, falling back to a heuristic key for
    reports saved before that feature existed.
  - `--suppressions` (app.cli.suppression) -- drop findings matching a
    known-accepted-risk fingerprint from both the rendered output and
    the --fail-on check, before either happens.
  - `--auth-config` (app.cli.auth) -- static/bearer/basic/header/cookie/
    form-login authentication, applied by the shared scanner HTTP client.
  - `--rate-limit` (app.cli.throttle) -- an optional RateLimiter
    consumed by shared GET and explicit non-GET scanner request paths. Does not
    change runner.py's one-module-at-a-time execution order.
  - `--quiet`/`--verbose` (app.cli.progress) -- --quiet suppresses the
    progress bar entirely (on_progress=None passed straight through to
    run_scan, which already accepts that); --verbose adds a one-line
    "previous module took N.NNs" note before each new module via
    RichProgressReporter, a drop-in OnProgress implementation. Mutually
    exclusive; see app.cli.progress.resolve_display_mode.
  - `--version` (app.cli.version) -- eager root-app callback, prints
    the installed package version (importlib.metadata, not hardcoded)
    and exits before any subcommand runs.
  - `scan-batch` (app.cli.batch) -- scan every target in a plain-text
    targets file (CIDR-expandable) and write one JSON report per
    target; --modules/--exclude-modules/--fail-on/--suppressions/
    --auth-config/--rate-limit all apply as one policy for the whole
    batch run, not per-target.

This file stays a coordinator: option resolution + one call each into
config/module_selection/runner/formatter/exit_codes. Actual logic
lives in those modules, not here.
"""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timezone
from pathlib import Path

import typer

from app.cli.commands.compare import compare as compare_command
from app.cli.commands.history import history_app
from app.cli.commands.history_core import DEFAULT_HISTORY_DIR, build_history_filename, sanitize_target
from app.cli.commands.doctor import doctor as doctor_command
from app.cli.commands.config_cmd import config_app
from app.cli.config import ConfigError, load_config
from app.cli.exit_codes import EXIT_USAGE_ERROR, ExitCodeUsageError, determine_exit_code
from app.cli.formatters.json_formatter import JSONFormatter
from app.cli.formatters.registry import FORMATTER_REGISTRY
from app.cli.models import CLIScanResult
from app.cli.result_processing import prepare_result
from app.cli.module_selection import ModuleSelectionError, resolve_modules
from app.cli.auth import AuthConfigError, AuthLoginError, AuthSession, load_auth_config, resolve_auth
from app.cli.batch import BatchTargetsError, parse_targets_file, summarize_batch
from app.cli.suppression import SuppressionError, apply_suppressions, load_suppressions
from app.cli.throttle import RateLimiter
from app.cli.progress import ProgressConfigError, RichProgressReporter, make_console, resolve_display_mode
from app.cli.version import VersionUnavailableError, get_version
from app.engine.runner import OnProgress, run_scan
from app.engine.profile_resolution import ProfileError, get_profile, ordered_profile_modules
from app.engine.scan_profiles import BUILTIN_PROFILES
from app.engine.port_selection import PortSelectorError, parse_port_selector
from app.engine.scanners.base import ScanContext
from app.engine.scanners.registry import MODULE_EXECUTION_ORDER
from app.engine.security.target_validation import validate_target_submission

app = typer.Typer(help="Standalone vulnerability scanner CLI -- no server or database required.")
app.add_typer(history_app, name="history")
app.add_typer(config_app, name="config")
app.command("compare")(compare_command)
app.command("doctor")(doctor_command)


def _version_callback(value: bool) -> None:
    # Be strict here: older incompatible Typer/Click combinations have passed
    # non-boolean sentinel values into eager callbacks. Only an explicit True
    # is allowed to trigger --version; ordinary subcommands must continue.
    if value is not True:
        return
    try:
        typer.echo(get_version())
    except VersionUnavailableError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)
    raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show the vulnscan version and exit.",
    ),
) -> None:
    """Standalone vulnerability scanner CLI -- no server or database required."""


async def _print_progress(module_name: str, completed_count: int, total_count: int) -> None:
    # Deliberately minimal -- see module docstring's extension-point
    # note. Kept synchronous-looking (no real await) but async because
    # runner.py's OnProgress type requires an awaitable.
    print(f"[{completed_count + 1}/{total_count}] Running {module_name}...", file=sys.stderr)


async def _run(
    target: str,
    timeout: float,
    selected_modules: list[str] | None = None,
    auth_config: Path | None = None,
    rate_limiter: RateLimiter | None = None,
    on_progress: OnProgress | None = _print_progress,
    scan_options: dict | None = None,
) -> CLIScanResult:
    validated = await validate_target_submission(target)

    # Resolved here (inside the same async function/event loop that
    # runs the scan itself) rather than via a second, separate
    # `asyncio.run()` call in `scan()` -- avoids spinning up two event
    # loops in sequence for one invocation. `resolve_auth` raises
    # AuthConfigError/AuthLoginError on failure; both propagate up
    # through this coroutine to whichever `asyncio.run(_run(...))`
    # call site is awaiting it (scan() or scan_batch()), where they're
    # caught and turned into a clean typer.Exit(code=2).
    auth_session: AuthSession | None = None
    if auth_config is not None:
        raw_auth_config = load_auth_config(auth_config)
        auth_session = await resolve_auth(raw_auth_config)

    context = ScanContext(
        target_value=validated.value,
        target_type=str(validated.target_type),
        resolved_ip=validated.resolved_ip,
        resolved_ips=validated.resolved_ips,
        auth_headers=auth_session.headers if auth_session else {},
        auth_cookies=auth_session.cookies if auth_session else {},
        rate_limiter=rate_limiter,
        scan_options=scan_options or {},
    )

    # `selected_modules`, if given, is now true skip-before-run: passed
    # straight through as `run_scan`'s `modules_to_run`, so an excluded
    # module is never invoked at all (zero requests, no
    # context.prior_results entry) rather than being run and then
    # discarded. See app/engine/runner.py's `run_scan` docstring
    # ("modules_to_run -- true skip-before-run (Prompt 8)") for the
    # exact semantics, including what a later module sees in
    # `prior_results` for a module that was excluded.
    modules_to_run = set(selected_modules) if selected_modules is not None else None

    started_at = datetime.now(timezone.utc)
    module_results = []
    async for result in run_scan(
        context, on_progress=on_progress, timeout=timeout, modules_to_run=modules_to_run
    ):
        module_results.append(result)
    finished_at = datetime.now(timezone.utc)

    return prepare_result(CLIScanResult(
        target_value=validated.value,
        target_type=str(validated.target_type),
        resolved_ip=validated.resolved_ip,
        started_at=started_at,
        finished_at=finished_at,
        module_results=module_results,
    ))


def _resolve_scan_options(selected_profile, ports: str | None, all_resolved_addresses: bool = False) -> dict:
    """Resolve profile defaults plus an optional explicit TCP port selector."""
    scan_options: dict = (
        {"port_scan_mode": selected_profile.port_scan_mode} if selected_profile else {}
    )
    if ports is not None:
        scan_options["port_scan_mode"] = "custom"
        scan_options["custom_ports"] = parse_port_selector(ports)
    if all_resolved_addresses:
        scan_options["all_resolved_addresses"] = True
    return scan_options


@app.command()
def scan(
    target: str = typer.Argument(..., help="Domain or IP to scan."),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write report to this file instead of stdout."
    ),
    format: str | None = typer.Option(
        None,
        "--format",
        "-f",
        help=f"One of: {', '.join(FORMATTER_REGISTRY)}. Default: config file value, else 'json'.",
    ),
    timeout: float | None = typer.Option(
        None,
        "--timeout",
        help="Per-module timeout in seconds. Default: config file value, else 60.0.",
    ),
    config: Path | None = typer.Option(
        None, "--config", help="Path to a TOML config file (default: ~/.vulnscan.toml)."
    ),
    modules: list[str] | None = typer.Option(
        None,
        "--modules",
        help="Only run these modules (repeatable). Cannot combine with --exclude-modules.",
    ),
    exclude_modules: list[str] | None = typer.Option(
        None,
        "--exclude-modules",
        help="Run all modules except these (repeatable). Cannot combine with --modules.",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Exit 1 if the highest-severity finding is at/above this severity "
        "(info|low|medium|high|critical). Default: never fail the exit code on findings.",
    ),
    save: bool = typer.Option(
        False, "--save", help="Also save this scan's JSON report to history (~/.vulnscan/history)."
    ),
    suppressions: Path | None = typer.Option(
        None,
        "--suppressions",
        help="Path to a suppressions TOML file (default: ~/.vulnscan/suppressions.toml). "
        "Suppressed findings are removed from output and from --fail-on before rendering.",
    ),
    auth_config: Path | None = typer.Option(
        None,
        "--auth-config",
        help="Path to a TOML auth config (static/bearer/form login). "
        "No default path -- omitting this flag scans unauthenticated.",
    ),
    rate_limit: float | None = typer.Option(
        None,
        "--rate-limit",
        help="Max requests per second an individual module should send to the target. "
        "Default: no throttling (today's behavior, unchanged).",
    ),
    quiet: bool = typer.Option(
        False,
        "--quiet",
        "-q",
        help="Suppress the progress bar entirely. Cannot combine with --verbose.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Print extra per-module timing detail alongside the progress bar. "
        "Cannot combine with --quiet.",
    ),
    profile: str | None = typer.Option(
        None, "--profile", help="Built-in profile: safe, standard, web, network, ci, or full."
    ),
    ports: str | None = typer.Option(
        None,
        "--ports",
        help="TCP ports/groups, e.g. '80,443,8000-8010,@web'. Overrides only the port list.",
    ),
    all_resolved_addresses: bool = typer.Option(
        False,
        "--all-resolved-addresses",
        help="Opt in to TCP port scans of every validated DNS address (maximum 8). Service and UDP checks remain on the selected address.",
    ),
) -> None:
    """Run a full scan against TARGET and print/save a report."""
    try:
        file_defaults = load_config(config)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)

    resolved_format = format if format is not None else file_defaults.get("format", "json")
    resolved_profile_name = profile if profile is not None else file_defaults.get("profile")
    selected_profile = None
    if resolved_profile_name:
        if modules or exclude_modules:
            typer.echo("--profile cannot be combined with --modules or --exclude-modules.", err=True)
            raise typer.Exit(code=2)
        try:
            selected_profile = get_profile(resolved_profile_name, MODULE_EXECUTION_ORDER)
        except ProfileError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=2)
    resolved_timeout = timeout if timeout is not None else (
        selected_profile.module_timeout_seconds if selected_profile else file_defaults.get("timeout", 60.0)
    )

    formatter = FORMATTER_REGISTRY.get(resolved_format)
    if formatter is None:
        typer.echo(f"Unknown format '{resolved_format}'. Available: {', '.join(FORMATTER_REGISTRY)}", err=True)
        raise typer.Exit(code=2)

    # CLI flags win over config-file values here too: only fall back
    # to the config file's include/exclude lists when neither
    # --modules nor --exclude-modules was passed at all.
    resolved_include = (
        ordered_profile_modules(selected_profile, MODULE_EXECUTION_ORDER)
        if selected_profile else (modules if modules else file_defaults.get("include_modules"))
    )
    resolved_exclude = None if selected_profile else (
        exclude_modules if exclude_modules else file_defaults.get("exclude_modules")
    )

    try:
        selected_modules = resolve_modules(MODULE_EXECUTION_ORDER, resolved_include, resolved_exclude)
    except ModuleSelectionError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)

    resolved_rate_limit = rate_limit if rate_limit is not None else (
        selected_profile.requests_per_second if selected_profile else None
    )
    limiter = RateLimiter(requests_per_second=resolved_rate_limit) if resolved_rate_limit is not None else None

    try:
        display_mode = resolve_display_mode(quiet, verbose)
    except ProgressConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)

    try:
        resolved_scan_options = _resolve_scan_options(selected_profile, ports, all_resolved_addresses)
    except PortSelectorError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    reporter: RichProgressReporter | None = None
    if display_mode == "quiet":
        on_progress = None  # run_scan already accepts on_progress=None -- no change needed there
    else:
        console = make_console(quiet, verbose)
        reporter = RichProgressReporter(console, verbose=(display_mode == "verbose"))
        on_progress = reporter

    try:
        result = asyncio.run(
            _run(
                target,
                resolved_timeout,
                selected_modules,
                auth_config=auth_config,
                rate_limiter=limiter,
                on_progress=on_progress,
                scan_options=resolved_scan_options,
            )
        )
    except (AuthConfigError, AuthLoginError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)

    if reporter is not None:
        reporter.finish()

    try:
        suppression_entries = load_suppressions(suppressions)
    except SuppressionError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)
    if suppression_entries:
        outcome = apply_suppressions(result, suppression_entries)
        result = prepare_result(outcome.filtered_result)
        if not quiet:
            typer.echo(outcome.summary_line(), err=True)

    rendered = formatter.render(result)

    if output is not None:
        output.write_text(rendered)
        if not quiet:
            typer.echo(f"Report written to {output}", err=True)
    else:
        # The rendered report itself is the primary output channel
        # (what --quiet's "useful for scripting/piping" framing is
        # protecting), so this is NEVER gated behind `quiet` -- only
        # the informational status lines above/below it are.
        typer.echo(rendered)

    if save:
        history_dir = DEFAULT_HISTORY_DIR
        history_dir.mkdir(parents=True, exist_ok=True)
        history_path = history_dir / build_history_filename(target)
        history_path.write_text(JSONFormatter().render(result))
        if not quiet:
            typer.echo(f"Saved to history: {history_path}", err=True)

    try:
        exit_code = determine_exit_code(result, fail_on)
    except ExitCodeUsageError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    raise typer.Exit(code=exit_code)


@app.command("list-modules")
def list_modules() -> None:
    """List every registered scanner module, in execution order."""
    for name in MODULE_EXECUTION_ORDER:
        typer.echo(name)


@app.command("modules", hidden=True)
def modules_alias() -> None:
    """Backward-compatible alias for ``list-modules``."""
    list_modules()


@app.command("port-groups")
def port_groups() -> None:
    """List named groups accepted by ``scan --ports``."""
    from app.engine.port_catalog import PORT_GROUPS

    for name, group_ports in PORT_GROUPS.items():
        typer.echo(f"@{name}: {','.join(str(port) for port in group_ports)}")


@app.command("profiles")
def list_profiles() -> None:
    """List built-in scan profiles and their safety posture."""
    for profile in BUILTIN_PROFILES.values():
        typer.echo(f"{profile.name}: {profile.display_name}")
        typer.echo(f"  modules={len(profile.modules)} timeout={profile.module_timeout_seconds}s "
                   f"rate={profile.requests_per_second or 'unlimited'} port_mode={profile.port_scan_mode or 'none'}")
        typer.echo(f"  {profile.safety_description}")


@app.command("scan-batch")
def scan_batch(
    targets_file: Path = typer.Option(
        ..., "--targets-file", help="Plain text file, one target per line (# comments, CIDR supported)."
    ),
    output_dir: Path = typer.Option(
        ..., "--output-dir", help="Directory to write one JSON report per target into."
    ),
    timeout: float = typer.Option(60.0, "--timeout", help="Per-module timeout in seconds, applied to every target."),
    config: Path | None = typer.Option(
        None, "--config", help="Path to a TOML config file (default: ~/.vulnscan.toml)."
    ),
    modules: list[str] | None = typer.Option(
        None, "--modules", help="Only run these modules (repeatable). Applies to every target in the batch."
    ),
    exclude_modules: list[str] | None = typer.Option(
        None, "--exclude-modules", help="Run all modules except these (repeatable). Applies to every target."
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Exit 1 if ANY target's highest-severity finding is at/above this severity. "
        "One policy for the whole batch, same semantics as `scan`'s --fail-on.",
    ),
    suppressions: Path | None = typer.Option(
        None,
        "--suppressions",
        help="Path to a suppressions TOML file, applied to every target's result before it's "
        "written and before the batch-wide --fail-on check. Same file/semantics as `scan`'s "
        "--suppressions -- one suppression policy for the whole batch, not per-target.",
    ),
    auth_config: Path | None = typer.Option(
        None,
        "--auth-config",
        help="Path to a TOML auth config, applied identically to every target in the batch "
        "(one login/credential policy for the whole batch run, same as `scan`'s --auth-config).",
    ),
    rate_limit: float | None = typer.Option(
        None,
        "--rate-limit",
        help="Max requests per second an individual module should send, applied to every "
        "target's scan (same semantics as `scan`'s --rate-limit).",
    ),
) -> None:
    """Scan every target in TARGETS_FILE and write one JSON report per target into OUTPUT_DIR.

    --modules/--exclude-modules/--fail-on/--suppressions/--auth-config/--rate-limit are
    ALL one policy for the entire batch run, not resolved per-target -- intentional (see
    HANDOFF_cliB_batch.md's "Flag applicability across the batch" section). --suppressions/
    --auth-config/--rate-limit were not part of Prompt 5's own original diff (Prompts 2-4
    hadn't been integrated yet when it was written) -- added here by the gatekeeper for
    consistency with `scan`'s flag set, since `_run()` already accepts both and leaving
    batch scans unable to authenticate/throttle/suppress would otherwise be a silent gap.
    """
    try:
        file_defaults = load_config(config)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)

    resolved_timeout = timeout if timeout is not None else file_defaults.get("timeout", 60.0)
    resolved_include = modules if modules else file_defaults.get("include_modules")
    resolved_exclude = exclude_modules if exclude_modules else file_defaults.get("exclude_modules")

    try:
        targets = parse_targets_file(targets_file)
    except BatchTargetsError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)

    if not targets:
        typer.echo(f"No targets found in {targets_file}.", err=True)
        raise typer.Exit(code=2)

    try:
        selected_modules = resolve_modules(MODULE_EXECUTION_ORDER, resolved_include, resolved_exclude)
    except ModuleSelectionError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)

    try:
        suppression_entries = load_suppressions(suppressions)
    except SuppressionError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2)

    limiter = RateLimiter(requests_per_second=rate_limit) if rate_limit is not None else None

    output_dir.mkdir(parents=True, exist_ok=True)

    results: dict[str, CLIScanResult | Exception] = {}
    for target in targets:
        typer.echo(f"Scanning {target} ...", err=True)
        try:
            result = asyncio.run(
                _run(target, resolved_timeout, selected_modules, auth_config=auth_config, rate_limiter=limiter)
            )
        except Exception as exc:  # noqa: BLE001 -- one bad target must not kill the batch
            typer.echo(f"  FAILED: {target}: {exc}", err=True)
            results[target] = exc
            continue

        if suppression_entries:
            outcome = apply_suppressions(result, suppression_entries)
            result = prepare_result(outcome.filtered_result)
            typer.echo(f"  {outcome.summary_line()}", err=True)

        results[target] = result
        report_path = output_dir / f"{sanitize_target(target)}.json"
        report_path.write_text(JSONFormatter().render(result))
        typer.echo(f"  Wrote {report_path}", err=True)

    summary = summarize_batch(results)
    typer.echo(
        f"\nBatch complete: {summary.completed_targets}/{summary.total_targets} "
        f"completed, {summary.errored_targets} errored, "
        f"{summary.total_findings} total findings, "
        f"overall highest severity: {summary.overall_highest_severity or 'none'}",
    )
    if summary.errored_targets:
        typer.echo("Errored targets:", err=True)
        for target, message in summary.errored_target_details.items():
            typer.echo(f"  {target}: {message}", err=True)

    # Same exit-code contract as `scan`, applied batch-wide: exit 1 if
    # ANY completed target's highest_severity meets --fail-on, exit 3
    # if ANY completed target's own modules all failed outright (that
    # target completed the batch loop -- it's in `results` as a
    # CLIScanResult, not an Exception -- but determine_exit_code still
    # correctly reports EXIT_SCAN_FAILED for it because every one of
    # its ModuleResults came back ModuleStatus.FAILURE with zero
    # findings). Reuses determine_exit_code per-target rather than
    # reimplementing the threshold comparison, then folds to the worst
    # (highest) outcome across the batch via plain max() -- 3 > 1 > 0
    # already orders "all-modules-failed" above "found something
    # fail-on-worthy" above "clean", so no special-casing is needed or
    # correct here. An earlier version of this loop special-cased
    # EXIT_SCAN_FAILED down to 0, on the theory that
    # summary.errored_targets already surfaces a failed target -- that
    # reasoning doesn't hold: errored_targets only counts targets that
    # raised an Exception during scanning (see batch.py), not targets
    # that scanned successfully but had every module fail internally,
    # so that case was silently exiting 0 with no signal in either the
    # exit code or the printed summary. Fixed by removing the
    # special-case; a target's own EXIT_SCAN_FAILED status now
    # correctly propagates as this command's exit code.
    exit_code = 0
    for target, outcome in results.items():
        if isinstance(outcome, Exception):
            continue
        try:
            target_exit = determine_exit_code(outcome, fail_on)
        except ExitCodeUsageError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=EXIT_USAGE_ERROR)
        exit_code = max(exit_code, target_exit)

    raise typer.Exit(code=exit_code)


if __name__ == "__main__":
    app()
