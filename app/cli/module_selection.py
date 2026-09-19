"""
Module selection (--modules / --exclude-modules) -- CLI expansion, Prompt 4 Part A.

`resolve_modules` is a pure function: given the full, ordered list of
registered module names (callers should pass
`app.engine.scanners.registry.MODULE_EXECUTION_ORDER`, not a
hand-maintained copy) plus optional include/exclude lists, it returns
the subset that should actually run, still in
`MODULE_EXECUTION_ORDER`'s original order.

No I/O, no engine/runner imports -- same purity rule as
app/cli/formatters/base.py's OutputFormatter.render.

## Why unknown names are an error, not silently ignored

A typo in --modules (e.g. "sqli_scaner") silently producing an empty
or partial run is exactly the kind of failure a CI pipeline won't
notice until someone goes looking for why a category of findings
stopped showing up. Failing loudly and immediately is the only choice
that surfaces that class of mistake at the point it's made.

## Why --modules and --exclude-modules together is an error

They're two different ways of expressing the same intent (which
modules to run), and combining them has no single unambiguous
semantic -- "include wins", "exclude wins", and "intersect" are all
defensible, which is itself the argument against picking one silently.
Forcing the caller to pick one flag keeps `resolve_modules`'s contract
simple and keeps `--exclude-modules sqli_scanner --modules sqli_scanner`
(a direct self-contradiction) from resolving to *something* nobody
asked for.
"""

from __future__ import annotations


class ModuleSelectionError(ValueError):
    """Raised for any invalid include/exclude combination or unknown module name."""


def resolve_modules(
    all_modules: list[str],
    include: list[str] | None = None,
    exclude: list[str] | None = None,
) -> list[str]:
    """Return the subset of `all_modules` to run, in `all_modules`' order.

    - Neither `include` nor `exclude` given -> returns `all_modules` unchanged.
    - `include` given (and `exclude` is None/empty) -> returns only the
      named modules, in `all_modules`' original order (not the order
      they were passed in `include`).
    - `exclude` given (and `include` is None/empty) -> returns
      `all_modules` minus the named modules.
    - Both given (non-empty) -> raises ModuleSelectionError.
    - Any name in `include` or `exclude` that isn't in `all_modules` ->
      raises ModuleSelectionError naming every unknown name found
      (not just the first), so a caller with multiple typos sees all
      of them in one pass instead of fixing-and-rerunning repeatedly.
    - An `include` that resolves to an empty list (e.g. `include=[]`
      explicitly passed) is treated the same as "no include given" --
      only a non-empty list activates filtering. Same for `exclude`.
    """
    include = include or None
    exclude = exclude or None

    if include and exclude:
        raise ModuleSelectionError(
            "--modules and --exclude-modules cannot both be given -- "
            "choose one. (Combining them has no single unambiguous "
            "meaning; see module_selection.py's docstring.)"
        )

    all_set = set(all_modules)

    if include:
        unknown = [name for name in include if name not in all_set]
        if unknown:
            raise ModuleSelectionError(
                f"Unknown module name(s) in --modules: {', '.join(unknown)}. "
                f"Available: {', '.join(all_modules)}"
            )
        include_set = set(include)
        return [name for name in all_modules if name in include_set]

    if exclude:
        unknown = [name for name in exclude if name not in all_set]
        if unknown:
            raise ModuleSelectionError(
                f"Unknown module name(s) in --exclude-modules: {', '.join(unknown)}. "
                f"Available: {', '.join(all_modules)}"
            )
        exclude_set = set(exclude)
        return [name for name in all_modules if name not in exclude_set]

    return list(all_modules)
