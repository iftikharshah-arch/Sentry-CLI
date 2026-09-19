"""
Task 03 -- CLI Port Options and Port-Group Listing.

## Task 01 / Task 02 dependency -- reconciled by Task 10 (gatekeeper)

This file originally assumed Task 01's port catalogue would land at
`app.engine.ports.catalogue.PORT_GROUPS` and Task 02's selector parser at
`app.engine.ports.selector.parse_port_selector` / `PortSelectorError`,
with a local, contract-compliant stub registered in `sys.modules` as a
fallback for whichever of those two modules didn't exist yet in a given
sandbox (mirroring the established pattern in
`tests/unit/cli/_round2_stubs.py`).

Both modules have since landed, at `app.engine.port_catalog` and
`app.engine.port_selection` respectively -- not the `app.engine.ports.*`
paths originally assumed. The gatekeeper (Task 10) updated the import
probe below (and the matching lazy imports inside `app/cli/main.py`) to
the real paths; the inline stub is kept only as a fallback for a sandbox
that somehow lacks the real modules, and is otherwise dead code once they
are present, which they are here.

Real contract (as actually implemented, for reference):
  - `PORT_GROUPS: dict[str, tuple[int, ...]]` -- group name (no `@`)
    -> deterministic, ordered, immutable port tuple.
  - `parse_port_selector(raw: str) -> tuple[int, ...]` -- comma-separated
    explicit ports, numeric ranges, and `@group` references -> ordered,
    de-duplicated port tuple (not a list, unlike this file's original
    stub -- see the tuple-vs-list fix applied throughout this file's
    assertions below). Raises `PortSelectorError` on any invalid input.
"""

from __future__ import annotations

import sys
import types

import pytest

try:
    from app.engine.port_catalog import PORT_GROUPS
    from app.engine.port_selection import PortSelectorError, parse_port_selector

    _USING_REAL_TASK_01_02 = True
except ImportError:
    _USING_REAL_TASK_01_02 = False

    class PortSelectorError(ValueError):
        """Stub matching Task 02's documented contract: raised for any
        invalid --ports syntax (unknown group, bad port, empty segment)."""

    # Deterministic, ordered -- matches the task doc's own example
    # ("80,443,@web,@database") plus one extra group so the
    # `port-groups` listing test has more than two rows to check.
    PORT_GROUPS: dict[str, tuple[int, ...]] = {
        "web": (80, 443, 8080, 8443),
        "database": (1433, 1521, 3306, 5432, 6379, 27017),
        "mail": (25, 110, 143, 587, 993, 995),
    }

    def parse_port_selector(raw: str) -> list[int]:
        """Stub matching Task 02's documented contract: parse a
        comma-separated selector of explicit ports and @group names
        into an ordered, de-duplicated list of ints, using
        `PORT_GROUPS`. Pure -- no I/O, no file/shell parsing."""
        if raw is None or not raw.strip():
            raise PortSelectorError("--ports must not be empty.")
        resolved: list[int] = []
        seen: set[int] = set()

        def _add(port: int) -> None:
            if port not in seen:
                seen.add(port)
                resolved.append(port)

        for raw_segment in raw.split(","):
            segment = raw_segment.strip()
            if not segment:
                raise PortSelectorError(f"Invalid --ports syntax: empty segment in '{raw}'.")
            if segment.startswith("@"):
                group_name = segment[1:]
                if not group_name:
                    raise PortSelectorError(f"Invalid --ports syntax: empty group name in '{raw}'.")
                if group_name not in PORT_GROUPS:
                    known = ", ".join(f"@{name}" for name in PORT_GROUPS)
                    raise PortSelectorError(
                        f"Unknown port group '@{group_name}' in --ports. Known groups: {known}."
                    )
                for port in PORT_GROUPS[group_name]:
                    _add(port)
            else:
                if not segment.isdigit():
                    raise PortSelectorError(f"Invalid port '{segment}' in --ports: must be a positive integer.")
                port = int(segment)
                if not (1 <= port <= 65535):
                    raise PortSelectorError(f"Invalid port '{segment}' in --ports: must be between 1 and 65535.")
                _add(port)
        return resolved

    # `app/cli/main.py` imports Task 01/02 lazily -- only inside
    # `_resolve_scan_options` (when `--ports` is actually given) and
    # inside `port_groups()` -- specifically so the rest of the CLI
    # keeps working today without these two modules (see the note
    # above `_resolve_scan_options` in main.py). That means a plain
    # module-level `from app.engine... import ...` fallback here
    # wouldn't be enough: main.py's *own* internal lazy imports would
    # still try to import the real (missing) module every time and
    # fail. Registering fake modules in `sys.modules` at the real,
    # landed paths makes those internal lazy imports resolve to this
    # stub transparently in that fallback scenario.
    _fake_catalog = types.ModuleType("app.engine.port_catalog")
    _fake_catalog.PORT_GROUPS = PORT_GROUPS
    _fake_selection = types.ModuleType("app.engine.port_selection")
    _fake_selection.PortSelectorError = PortSelectorError
    _fake_selection.parse_port_selector = parse_port_selector
    sys.modules["app.engine.port_catalog"] = _fake_catalog
    sys.modules["app.engine.port_selection"] = _fake_selection


from app.cli.main import _resolve_scan_options, port_groups  # noqa: E402  (after stub fallback setup above)
from app.engine.scan_profiles import BUILTIN_PROFILES


# ---------------------------------------------------------------------------
# Legacy scan-option construction unchanged (no --ports)


def test_no_profile_no_ports_is_empty_dict():
    assert _resolve_scan_options(None, None) == {}


def test_profile_no_ports_matches_legacy_behavior():
    profile = BUILTIN_PROFILES["standard"]
    assert _resolve_scan_options(profile, None) == {"port_scan_mode": profile.port_scan_mode}


def test_profile_with_none_port_scan_mode_no_ports_unchanged():
    # e.g. the "ci" profile, whose modules don't include port_scanner
    # at all -> port_scan_mode is None. --ports absent must not
    # invent a port_scan_mode that wasn't there before.
    profile = next(p for p in BUILTIN_PROFILES.values() if p.port_scan_mode is None)
    assert _resolve_scan_options(profile, None) == {"port_scan_mode": None}


# ---------------------------------------------------------------------------
# Valid --ports


def test_ports_explicit_only():
    result = _resolve_scan_options(None, "80,443")
    assert result["port_scan_mode"] == "custom"
    # Task 10 note: parse_port_selector's real, landed contract returns
    # tuple[int, ...], not list[int] as this file originally assumed while
    # Task 02 hadn't landed yet. port_scanner.py's own "custom" branch
    # already does `list(scan_options.get("custom_ports") or [])`, so this
    # is a type-only fix with no behavior change downstream.
    assert result["custom_ports"] == (80, 443)


def test_ports_group_only():
    result = _resolve_scan_options(None, "@web")
    assert result["port_scan_mode"] == "custom"
    assert result["custom_ports"] == PORT_GROUPS["web"]


def test_ports_mixed_explicit_and_groups_matches_task_doc_example():
    result = _resolve_scan_options(None, "80,443,@web,@database")
    expected: list[int] = []
    for port in (80, 443, *PORT_GROUPS["web"], *PORT_GROUPS["database"]):
        if port not in expected:
            expected.append(port)
    assert result["custom_ports"] == tuple(expected)


def test_ports_deduplicates_while_preserving_first_occurrence_order():
    result = _resolve_scan_options(None, "443,80,@web")
    # 443 and 80 both also appear in @web; first-seen order wins and
    # each port appears exactly once.
    assert result["custom_ports"][:2] == (443, 80)
    assert len(result["custom_ports"]) == len(set(result["custom_ports"]))


# ---------------------------------------------------------------------------
# Invalid --ports syntax


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "80,,443",
        "@nosuchgroup",
        "80,@nosuchgroup",
        "not_a_port",
        "0",
        "70000",
        "-1",
        "@",
    ],
)
def test_invalid_ports_raises_port_selector_error(raw):
    with pytest.raises(PortSelectorError):
        _resolve_scan_options(None, raw)


def test_invalid_ports_does_not_leak_a_traceback_type():
    # Whatever it raises must be catchable as PortSelectorError
    # specifically (this is what main.py's scan() catches to turn into
    # a clean usage-error exit), not a bare Exception/ValueError-only
    # escape.
    with pytest.raises(PortSelectorError):
        _resolve_scan_options(None, "@definitely_not_a_real_group")


# ---------------------------------------------------------------------------
# Profile + --ports: only the port list changes


def test_profile_plus_ports_overrides_only_port_list():
    profile = BUILTIN_PROFILES["web"]
    baseline = _resolve_scan_options(profile, None)
    with_ports = _resolve_scan_options(profile, "80,443")

    # port_scan_mode is forced to "custom" and custom_ports appears...
    assert with_ports["port_scan_mode"] == "custom"
    assert with_ports["custom_ports"] == (80, 443)
    # ...but nothing else about scan_options grows keys the baseline
    # didn't already imply, and this function never touches
    # modules/rate-limit/timeout at all -- those are resolved
    # independently in scan(), never passed into this helper.
    assert set(with_ports.keys()) - set(baseline.keys()) <= {"custom_ports"}


def test_profile_plus_ports_does_not_mutate_profile_object():
    profile = BUILTIN_PROFILES["standard"]
    original_mode = profile.port_scan_mode
    _resolve_scan_options(profile, "80,443")
    assert profile.port_scan_mode == original_mode


# ---------------------------------------------------------------------------
# `port-groups` command: stable, deterministic output


def test_port_groups_lists_every_group_with_its_ports(capsys):
    port_groups()
    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == len(PORT_GROUPS)
    for name, ports in PORT_GROUPS.items():
        expected_line = f"@{name}: {','.join(str(p) for p in ports)}"
        assert expected_line in lines


def test_port_groups_output_is_stable_across_calls(capsys):
    port_groups()
    first = capsys.readouterr().out
    port_groups()
    second = capsys.readouterr().out
    assert first == second
