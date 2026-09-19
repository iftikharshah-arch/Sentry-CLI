"""
Rich terminal UX -- CLI professionalization round 2, Prompt 6.

Two things:

  - `resolve_display_mode(quiet, verbose) -> "quiet" | "normal" | "verbose"`
    and `make_console(quiet, verbose) -> rich.console.Console`: turn
    the `scan` command's `--quiet`/`--verbose` flags into a configured
    `Console`.
  - `RichProgressReporter`: a drop-in replacement for `main.py`'s
    current `_print_progress`, rendering a live `rich.progress.Progress`
    bar instead of one `print(..., file=sys.stderr)` line per module.

## Why `rich` is imported lazily, not at module level

This sandbox (like every implementer's, per the round-2 shared
context) has no network access, and `rich` -- while declared in
pyproject.toml's `cli` extra -- is not installed here. Importing it at
module level would make `app/cli/progress.py` itself unimportable in
this environment, which would also make `resolve_display_mode` --
the actual decision logic this file adds, and the only part of it that
doesn't need `rich` to be meaningfully tested -- untestable too. So
`rich` is only ever imported inside the functions/methods that
actually build or drive a live `Console`/`Progress` (`make_console`,
`RichProgressReporter._ensure_progress`), never at the top of the
file. `TYPE_CHECKING`-guarded imports are used for type hints so
static analysis still sees the real `rich` types without requiring the
package to be installed to import this module at runtime.

## Signature contract with app.engine.runner.OnProgress

    # app/engine/runner.py:
    OnProgress = Callable[[str, int, int], Awaitable[None]]

`RichProgressReporter` must be *callable* with
`(module_name: str, completed_count: int, total_count: int)` and
return an `Awaitable[None]`. `__call__` below is declared `async def`,
which satisfies that: calling an instance returns a coroutine object,
which is an `Awaitable[None]` (nothing is ever returned from the
function body, so it resolves to `None`), exactly matching `OnProgress`'s
shape. See HANDOFF_cliB_progress.md for both signatures quoted side by
side for the gatekeeper to eyeball directly, since this reasoning
could not be executed against a real `typer`/`runner.py` call in this
sandbox (see NOT VERIFIED there).
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from rich.console import Console
    from rich.progress import Progress, TaskID

DisplayMode = Literal["quiet", "normal", "verbose"]


class ProgressConfigError(ValueError):
    """Raised when --quiet and --verbose are both given."""


def resolve_display_mode(quiet: bool, verbose: bool) -> DisplayMode:
    """Pure decision: which of quiet/normal/verbose does this flag pair select?

    - `quiet=True, verbose=True` -> raises `ProgressConfigError`.
      There's no sensible blend of "suppress non-essential output
      entirely" and "print extra detail" -- forcing the caller to pick
      one avoids silently choosing a winner (same reasoning
      `app.cli.module_selection.resolve_modules` uses for
      `--modules`/`--exclude-modules` both being given).
    - `quiet=True, verbose=False` -> `"quiet"`.
    - `verbose=True, quiet=False` -> `"verbose"`.
    - neither -> `"normal"`.

    No `rich` import here -- this function has zero dependency on the
    package being installed, which is deliberate: it's the part of
    this module's logic that's actually testable in a sandbox without
    `rich` available.
    """
    if quiet and verbose:
        raise ProgressConfigError("--quiet and --verbose cannot both be given.")
    if quiet:
        return "quiet"
    if verbose:
        return "verbose"
    return "normal"


def make_console(quiet: bool, verbose: bool) -> "Console":
    """Build a configured `rich.console.Console` for the given mode.

    - `"quiet"` -> a `Console(quiet=True)`: every `.print()` call
      becomes a no-op. (Per `rich`'s documented `Console(quiet=...)`
      constructor argument -- I could not execute this against the
      real package in this sandbox; see NOT VERIFIED in the handoff.)
    - `"normal"` / `"verbose"` -> a `Console(stderr=True)`, matching
      where the current `_print_progress` already writes (stderr,
      keeping stdout clean for the actual rendered report). The
      normal/verbose distinction itself is applied by
      `RichProgressReporter`'s own per-module detail lines, not by
      `Console` configuration -- both modes get the same kind of
      console, just used differently by the reporter.

    Raises `ProgressConfigError` (via `resolve_display_mode`) if both
    `quiet` and `verbose` are True -- callers should let that propagate
    to `main.py`'s existing "echo to stderr + `typer.Exit(code=2)`"
    pattern, same as an unknown `--format` or `ModuleSelectionError`.
    """
    mode = resolve_display_mode(quiet, verbose)

    from rich.console import Console

    if mode == "quiet":
        return Console(quiet=True)
    return Console(stderr=True)


class RichProgressReporter:
    """Drop-in replacement for `main.py`'s `_print_progress`.

    Renders a single live `rich.progress.Progress` bar (module name +
    completed/total + elapsed time) instead of one printed line per
    module. In verbose mode, also prints a short timing line for the
    *previous* module each time a new one starts (see `__call__`'s
    docstring for why it's the previous module's timing, not the
    current one's).

    Construction (`__init__`) does no `rich` work and is fully
    testable without the package installed -- it just records
    arguments and initializes empty state. The actual `Progress`
    object is created lazily, on the first `__call__`, in
    `_ensure_progress` -- that's the only method here that imports
    `rich.progress`.
    """

    def __init__(self, console: "Console", *, verbose: bool = False) -> None:
        self._console = console
        self._verbose = verbose
        self._progress: "Progress | None" = None
        self._task_id: "TaskID | None" = None
        self._last_module_started_at: float | None = None

    def _ensure_progress(self, total_count: int) -> "Progress":
        if self._progress is None:
            from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn

            self._progress = Progress(
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("{task.completed}/{task.total}"),
                TimeElapsedColumn(),
                console=self._console,
                transient=False,
            )
            self._progress.start()
            self._task_id = self._progress.add_task("Starting scan...", total=total_count)
        return self._progress

    async def __call__(self, module_name: str, completed_count: int, total_count: int) -> None:
        """Matches `OnProgress` exactly -- see module docstring.

        Per `app.engine.runner.run_scan`'s docstring, this is awaited
        *immediately before* each module starts, with `completed_count`
        being the number of modules already finished. So on the call
        for e.g. the 3rd module, `completed_count == 2` and the timing
        line printed (in verbose mode) is for module 2 -- the one that
        just finished -- not module 3, which hasn't run yet. There is
        deliberately no "final module finished" call from this
        function: `OnProgress` is never invoked after the *last*
        module completes (see `run_scan`'s loop -- `on_progress` fires
        once per module, before that module runs, and nothing fires
        after the loop ends). Closing/stopping the live `Progress`
        display is therefore `main.py`'s job, once its own
        `async for ... in run_scan(...)` loop exits -- see this
        class's `finish()` method and the proposed main.py diff in
        HANDOFF_cliB_progress.md.
        """
        progress = self._ensure_progress(total_count)
        progress.update(self._task_id, completed=completed_count, description=f"Running {module_name}")

        if self._verbose:
            now = time.monotonic()
            if self._last_module_started_at is not None:
                elapsed = now - self._last_module_started_at
                self._console.print(f"  [dim]previous module took {elapsed:.2f}s[/dim]")
            self._last_module_started_at = now

    def finish(self) -> None:
        """Stop the live display and print a final 'completed' state.

        Must be called by the caller once `run_scan`'s loop has been
        fully consumed (all modules actually finished running) -- see
        `__call__`'s docstring for why this can't be done from inside
        `__call__` itself. A no-op if no module ever actually ran
        (`_progress` still None, e.g. an empty `--modules` selection
        that filtered everything out before any progress call fired).
        """
        if self._progress is not None:
            if self._task_id is not None:
                self._progress.update(self._task_id, description="Scan complete")
            self._progress.stop()
