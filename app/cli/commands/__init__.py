"""CLI subcommand packages (history, compare, ...). Each subcommand's
typer wiring lives in its own file and is registered onto the root
`app` in app/cli/main.py -- never inlined there directly, per
app/cli/main.py's docstring.
"""
