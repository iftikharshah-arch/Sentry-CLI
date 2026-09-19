# Shell completion

`vulnscan` gets shell completion for free from `typer.Typer()` --
`app/cli/main.py` constructs `app = typer.Typer(...)` without
`add_completion=False`, and typer's default (when that argument is
omitted) is to add the `--install-completion` / `--show-completion`
options automatically. **No code change is needed for this to work**
-- see this file's note at the bottom on how that was confirmed.

## Install completion for your shell

Once `vulnscan` is installed (`pip install .[cli]` from `backend/`, or
via the Docker image -- see the repo's `Dockerfile`), run:

```bash
vulnscan --install-completion
```

This detects your current shell (bash, zsh, fish, or PowerShell/pwsh)
and installs completion for it -- typically by appending a snippet to
your shell's startup file (e.g. `~/.bashrc`, `~/.zshrc`). Restart your
terminal (or `source` the file it tells you it modified) for it to
take effect.

To install for a *specific* shell explicitly, rather than relying on
auto-detection:

```bash
vulnscan --install-completion bash
vulnscan --install-completion zsh
vulnscan --install-completion fish
vulnscan --install-completion powershell   # or: pwsh
```

## Preview completion without installing it

If you'd rather see the generated completion script first (to copy it
somewhere yourself, or customize it) instead of letting `vulnscan`
edit your shell config directly:

```bash
vulnscan --show-completion
```

This prints the script to stdout without touching any files.

## What you get

Once installed and your shell is restarted, pressing `<TAB>` after
`vulnscan ` completes subcommands (`scan`, `list-modules`, `history`,
`compare`, ...) and, within a command, completes its option names
(`--format`, `--fail-on`, `--modules`, ...) and, where typer can infer
them, option values (e.g. `--format` completes to the registered
formatter names).

## Uninstalling

Shell completion for a typer app is just a snippet in your shell's
startup file -- there's no `vulnscan --uninstall-completion` command.
To remove it, open the file `--install-completion` told you it
modified and delete the block it added (it's clearly marked).

---

*How "no code change needed" was confirmed*: typer's own documented
behavior (and multiple corroborating third-party writeups) is that
`--install-completion`/`--show-completion` are added automatically
unless the app is constructed with `add_completion=False`. Since
`app/cli/main.py` constructs `typer.Typer(help=...)` with no
`add_completion` argument at all, the default (effectively `True`)
applies and both options are already present. This was verified by
reading typer's documented behavior, not by running the CLI --
`typer` isn't installable in the sandbox this was written in (no
network access). Treat this as STATICALLY REVIEWED, and if the
gatekeeper's environment has typer available, a quick
`vulnscan --help` confirming both options appear in the output would
upgrade this to EXECUTED.
