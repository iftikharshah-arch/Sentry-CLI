# Task 03 — CLI Port Options and Port-Group Listing

## Your ownership boundary

You may create or edit only:

- `app/cli/main.py`
- an existing CLI helper only when essential
- `tests/unit/cli/test_port_options.py` (new)
- `HANDOFF_round6_cli_port_options.md` (new)

Do not edit scanner modules, scan profiles, settings, registry, or parser/catalogue
files owned by Tasks 01–02.

## Existing context

The CLI already has scan profiles and passes a `scan_options` mapping into the
engine. Task 02 exposes a port-selector parser. Existing calls without new flags
must behave exactly as before.

## Required work

Add an optional scan argument:

```text
vulnscan scan TARGET --ports "80,443,@web,@database"
```

When supplied, parse it through Task 02’s public API and place the resolved,
ordered explicit port list in the existing `scan_options` mapping for
`port_scanner`. It overrides only the TCP port list; it must not change selected
modules, rate limits, timeouts, or the rest of the profile.

Add a read-only command:

```text
vulnscan port-groups
```

It must list every group and its deterministic port list using the Task 01
catalogue. Invalid `--ports` must use the project’s existing CLI usage-error
convention, with no traceback.

## Non-negotiable quality rules

- Do not parse arbitrary files, shell fragments, or commands as port input.
- Do not change default profiles when `--ports` is absent.
- Do not add network calls or dependencies.
- Follow actual Typer conventions already used in `app/cli/main.py`.

## Tests to add and run

Test legacy scan-option construction unchanged, valid `--ports`, invalid syntax,
profile plus `--ports`, and stable `port-groups` output.

Run only the focused new test file and any directly affected existing CLI test.

## Handoff

Create `HANDOFF_round6_cli_port_options.md` with changed files, commands/tests
run, exact `scan_options` key/value contract, and integration notes.
