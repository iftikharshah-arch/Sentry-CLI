"""
Tests for `app.engine.runner.run_scan`'s `modules_to_run` parameter --
true skip-before-run for `--modules`/`--exclude-modules` (Prompt 8).

## Why this file fakes `app.engine.scanners.registry` instead of using
## the real one

`app.engine.runner` imports `MODULE_EXECUTION_ORDER`/`REGISTRY` from
`app.engine.scanners.registry`, which transitively imports every one
of the 23 concrete scanner modules -- several of which need `httpx`
and `pydantic`-backed `Settings`. Neither is installed in this sandbox
(no network access to `pip install` them either), which is the exact
same constraint `tests/unit/test_registry.py` already documented for
an earlier round ("registry.py transitively imports every scanner,
several of which need Settings (pydantic)").

Rather than reimplementing `run_scan`'s logic in the test (which would
prove nothing about the real code) or skipping verification entirely,
this file injects a fake `app.engine.scanners.registry` module into
`sys.modules` *before* `app.engine.runner` is imported. Python's
import system resolves `from app.engine.scanners.registry import X`
against `sys.modules` first, so `app.engine.runner`'s own `import`
statement picks up this fake module and never touches the real
scanner files. Everything downstream of that import -- the actual
`async for` loop, the `modules_to_run` filtering, the
`context.prior_results` writes -- is 100% real `runner.py` code
running for real, not mocked out. `app.engine.scanners.base` (real,
dependency-free -- no pydantic/httpx import) is used unmodified for
`ScanContext`/`ModuleResult`/`ModuleStatus`.

CONFIRMED LIMITATION: this file was executed directly with
`python3 -c ...` in the sandbox (see HANDOFF_claude8_module_skip_and_
test_harness.md) to hand-verify the exact assertions below before
being committed as this pytest file; `pytest` itself is not installed
in this sandbox either, so this file has NOT been run through the
real `pytest` collector here. It should be runnable as-is in any
environment with `pytest` on the path (no other new dependency).
"""

from __future__ import annotations

import sys
import types

import pytest


def _install_fake_registry(module_names: list[str]) -> tuple[types.ModuleType, list[str]]:
    """
    Install a fake `app.engine.scanners.registry` in `sys.modules` with
    `module_names` in `MODULE_EXECUTION_ORDER`, each backed by a
    `FakeScanner` that appends its own name to the returned `calls`
    list the moment `run()` is actually awaited -- i.e. `calls` is
    ground truth for "this module's request-sending code path actually
    executed", the same signal a real scanner's outbound HTTP call
    would represent.
    """
    from app.engine.scanners.base import ModuleResult, ModuleStatus

    calls: list[str] = []

    class FakeScanner:
        def __init__(self, name: str) -> None:
            self.name = name

        async def run(self, context):  # noqa: ANN001 -- test double, contract-compliant
            calls.append(self.name)
            return ModuleResult(module_name=self.name, status=ModuleStatus.SUCCESS)

    fake_registry = types.ModuleType("app.engine.scanners.registry")
    fake_registry.MODULE_EXECUTION_ORDER = list(module_names)
    fake_registry.REGISTRY = {name: FakeScanner(name) for name in module_names}
    sys.modules["app.engine.scanners.registry"] = fake_registry
    return fake_registry, calls


@pytest.fixture
def runner_with_fake_registry(monkeypatch):
    """
    Yields (`runner` module, `calls` list, `ScanContext` factory).
    Undoes the `sys.modules` / `app.engine.runner` cache mutation
    afterward so this fake registry can't leak into other test files
    that import the real `app.engine.runner` (or a differently-faked
    one) later in the same test session.
    """
    module_names = ["mod_a", "mod_b", "mod_c", "mod_d"]
    fake_registry, calls = _install_fake_registry(module_names)

    # Drop any previously-imported app.engine.runner so it re-resolves
    # its `from app.engine.scanners.registry import ...` against the
    # fake module just installed, not a real one some other test may
    # have already imported and cached.
    sys.modules.pop("app.engine.runner", None)
    import app.engine.runner as runner
    from app.engine.scanners.base import ScanContext

    def make_context() -> ScanContext:
        return ScanContext(target_value="test-target", target_type="domain", resolved_ip="203.0.113.10")

    yield runner, calls, make_context, module_names

    sys.modules.pop("app.engine.runner", None)
    sys.modules.pop("app.engine.scanners.registry", None)


class TestModulesToRunNoneIsUnchanged:
    """`modules_to_run=None` (the default) must be byte-for-byte the
    old, always-run-everything behavior -- every existing caller that
    doesn't pass this parameter (orchestrator.py in particular) must
    see zero behavior change."""

    @pytest.mark.asyncio
    async def test_default_runs_every_module_in_order(self, runner_with_fake_registry):
        runner, calls, make_context, module_names = runner_with_fake_registry
        context = make_context()

        results = [r async for r in runner.run_scan(context)]

        assert [r.module_name for r in results] == module_names
        assert calls == module_names
        assert list(context.prior_results.keys()) == module_names


class TestTrueSkipBeforeRun:
    @pytest.mark.asyncio
    async def test_excluded_module_never_invoked_and_never_in_prior_results(self, runner_with_fake_registry):
        runner, calls, make_context, module_names = runner_with_fake_registry
        context = make_context()

        results = [
            r async for r in runner.run_scan(context, modules_to_run={"mod_a", "mod_c"})
        ]

        # The core claim: mod_b/mod_d's FakeScanner.run() -- the stand-in
        # for "this module sent a request" -- was never called at all.
        assert calls == ["mod_a", "mod_c"]
        assert "mod_b" not in calls
        assert "mod_d" not in calls

        # Never yielded either.
        assert [r.module_name for r in results] == ["mod_a", "mod_c"]

        # And never written into context.prior_results -- a later
        # module reading context.prior_results.get("mod_b") sees None,
        # exactly like a module that never ran for any other reason.
        assert set(context.prior_results.keys()) == {"mod_a", "mod_c"}
        assert context.prior_results.get("mod_b") is None
        assert context.prior_results.get("mod_d") is None

    @pytest.mark.asyncio
    async def test_execution_order_preserved_among_selected_modules(self, runner_with_fake_registry):
        """Selecting mod_d and mod_a (in that order in the *set*) must
        still run/yield in MODULE_EXECUTION_ORDER's order (mod_a then
        mod_d), matching resolve_modules' own documented contract that
        selection order is irrelevant -- only registry order matters."""
        runner, calls, make_context, module_names = runner_with_fake_registry
        context = make_context()

        results = [r async for r in runner.run_scan(context, modules_to_run={"mod_d", "mod_a"})]

        assert [r.module_name for r in results] == ["mod_a", "mod_d"]
        assert calls == ["mod_a", "mod_d"]

    @pytest.mark.asyncio
    async def test_empty_set_runs_nothing(self, runner_with_fake_registry):
        """An empty (but non-None) `modules_to_run` is a real 'run
        nothing' request, not treated the same as None."""
        runner, calls, make_context, module_names = runner_with_fake_registry
        context = make_context()

        results = [r async for r in runner.run_scan(context, modules_to_run=set())]

        assert results == []
        assert calls == []
        assert context.prior_results == {}

    @pytest.mark.asyncio
    async def test_on_progress_total_reflects_only_modules_that_will_run(self, runner_with_fake_registry):
        """A progress bar built on `on_progress`'s `total` should count
        against the real amount of work (2 modules), not the full
        registry size (4), when modules are excluded."""
        runner, calls, make_context, module_names = runner_with_fake_registry
        context = make_context()

        progress_calls: list[tuple[str, int, int]] = []

        async def on_progress(name: str, completed: int, total: int) -> None:
            progress_calls.append((name, completed, total))

        _ = [
            r
            async for r in runner.run_scan(
                context, on_progress=on_progress, modules_to_run={"mod_a", "mod_c"}
            )
        ]

        assert progress_calls == [("mod_a", 0, 2), ("mod_c", 1, 2)]

    @pytest.mark.asyncio
    async def test_on_progress_never_called_for_excluded_modules(self, runner_with_fake_registry):
        runner, calls, make_context, module_names = runner_with_fake_registry
        context = make_context()

        progress_names: list[str] = []

        async def on_progress(name: str, completed: int, total: int) -> None:
            progress_names.append(name)

        _ = [
            r
            async for r in runner.run_scan(context, on_progress=on_progress, modules_to_run={"mod_a"})
        ]

        assert progress_names == ["mod_a"]
        assert "mod_b" not in progress_names


class TestDependentModuleDegradesGracefully:
    """The whole reason a prior round rejected true skip-before-run
    (see HANDOFF_cli_integration.md §3) was an unverified claim that a
    later module reading an excluded earlier module's prior_results
    entry might misbehave on a missing entry. This asserts the actual,
    now-verified contract at the runner layer: a missing entry is
    exactly `None`, indistinguishable from "that module failed/wasn't
    registered", which every real prior_results reader in this
    codebase already branches on explicitly (see this test file's
    sibling HANDOFF for the full audit: idor_scanner.py,
    csrf_scanner.py, ssrf_scanner.py, xxe_scanner.py,
    insecure_deserialization_scanner.py, service_scanner.py,
    command_injection_scanner.py)."""

    @pytest.mark.asyncio
    async def test_missing_entry_is_none_not_a_crash_or_placeholder(self, runner_with_fake_registry):
        runner, calls, make_context, module_names = runner_with_fake_registry
        context = make_context()

        _ = [r async for r in runner.run_scan(context, modules_to_run={"mod_c", "mod_d"})]

        # mod_a/mod_b were excluded -- a module like the real
        # ssrf_scanner reading context.prior_results.get("mod_a") gets
        # exactly None back, not a KeyError and not a synthesized
        # placeholder ModuleResult.
        assert context.prior_results.get("mod_a") is None
        assert "mod_a" not in context.prior_results
