"""
Batch / multi-target scanning primitives -- CLI professionalization
round 2, Prompt 5.

Pure, stdlib-only, no I/O beyond reading the targets file itself
(`parse_targets_file`) and no dependency on typer/rich/httpx, so this
is fully testable without the `cli` optional-dependency group
installed -- same split as `app/cli/commands/history_core.py` and
`app/cli/exit_codes.py`.

This module does NOT run any scans itself. It only:
  - turns a targets file into a flat list of target strings
    (expanding CIDR ranges), and
  - aggregates a caller-supplied mapping of
    {target: CLIScanResult | Exception} into a summary.

The actual per-target scan loop belongs in main.py's new `scan-batch`
command (see HANDOFF_cliB_batch.md for the proposed diff) -- kept out
of this module deliberately so the loop reuses main.py's existing
`_run()` helper rather than this module duplicating scan logic.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from app.cli.models import CLIScanResult

# Refuse to silently expand a CIDR block bigger than this many usable
# hosts. A /8 is ~16.7M addresses -- expanding that into a Python list
# (let alone actually scanning it) is not a "slow but works" situation,
# it's an OOM/hang waiting to happen. This cap is deliberately generous
# enough for "a big subnet someone actually scans" (a /16 is 65,534
# usable hosts, well under this) while still catching a typo'd /8 or a
# bare 0.0.0.0/0 before it does anything destructive.
MAX_CIDR_HOSTS = 65536

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


class BatchTargetsError(Exception):
    """Raised by `parse_targets_file` for a malformed targets file or
    a CIDR block that exceeds `MAX_CIDR_HOSTS`.

    A single exception type (rather than letting `ValueError`/
    `OSError` propagate raw) so the typer wrapper in main.py can catch
    one thing and print a clean message instead of a traceback --
    same "malformed input -> clear error, not a crash" pattern as
    `app/cli/config.py`'s `ConfigError` and
    `app/cli/module_selection.py`'s `ModuleSelectionError`.
    """


def _looks_like_cidr(line: str) -> bool:
    return "/" in line


def _expand_cidr(line: str) -> list[str]:
    """Expand one CIDR line into individual IP address strings.

    Convention chosen: include ALL addresses in the network, including
    the network and broadcast addresses for IPv4 (i.e. every address
    `ipaddress.ip_network(...).hosts()` would exclude, plus those two).
    Rationale: this is a *security scanner*, not a host-provisioning
    tool. The network/broadcast addresses are real IP addresses that
    can (and in practice sometimes do, on misconfigured targets)
    respond to scans -- silently excluding them because they're
    conventionally reserved for routing purposes would make a
    "scan my whole subnet" request quietly skip two addresses the
    user almost certainly expected to be covered. `.hosts()`'s usable-
    host convention makes sense for DHCP/provisioning; it doesn't make
    sense for "enumerate everything that might be listening here".
    For a /31 or /32 (no distinct network/broadcast under RFC 3021),
    this falls back to every address in the network, matching
    `ipaddress`'s own `hosts()` behavior for those special cases.
    """
    try:
        network = ipaddress.ip_network(line, strict=False)
    except ValueError as exc:
        raise BatchTargetsError(f"Invalid CIDR notation: {line!r} ({exc})") from exc

    num_addresses = network.num_addresses
    if num_addresses > MAX_CIDR_HOSTS:
        raise BatchTargetsError(
            f"CIDR block {line!r} expands to {num_addresses} addresses, "
            f"which exceeds the maximum of {MAX_CIDR_HOSTS}. Refusing to "
            "expand -- pass a smaller block, or list individual targets."
        )

    return [str(addr) for addr in network]


def parse_targets_file(path: Path) -> list[str]:
    """Read a plain-text targets file into a flat list of target strings.

    Format:
      - One target per line.
      - Blank lines (after stripping whitespace) are skipped.
      - Lines starting with '#' (after stripping leading whitespace)
        are skipped as comments.
      - A line containing '/' is treated as CIDR notation and expanded
        into individual IP address strings (see `_expand_cidr` for the
        exact convention and the `MAX_CIDR_HOSTS` cap). Everything else
        is passed through as a single target string (domain or bare IP)
        unchanged.

    Order is preserved: targets appear in the returned list in the same
    order their source line appeared in the file, and a CIDR line's
    expanded addresses appear in address order at that line's position.

    Raises `BatchTargetsError` if the file doesn't exist, isn't
    readable, or contains a CIDR line that's invalid or too large to
    expand under `MAX_CIDR_HOSTS`.
    """
    try:
        raw_text = path.read_text()
    except OSError as exc:
        raise BatchTargetsError(f"Could not read targets file {path}: {exc}") from exc

    targets: list[str] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _looks_like_cidr(line):
            targets.extend(_expand_cidr(line))
        else:
            targets.append(line)

    return targets


@dataclass
class BatchScanSummary:
    """Aggregated view across every target in a batch run.

    Fields are deliberately primitive/serializable (same convention as
    `CLIScanResult`) so main.py can print this directly or a future
    formatter could render it without extra transformation.
    """

    total_targets: int
    completed_targets: int
    errored_targets: int
    total_findings: int
    # target -> highest_severity ("info".."critical", or None if the
    # scan completed with zero findings). Only present for targets
    # that actually completed -- an errored target has no meaningful
    # severity, see `errored_target_details` instead.
    per_target_highest_severity: dict[str, str | None] = field(default_factory=dict)
    # target -> str(exception). Kept as a string (not the raw
    # Exception object) so this dataclass stays trivially serializable
    # to JSON, matching CLIScanResult's own "every field is a
    # primitive" convention.
    errored_target_details: dict[str, str] = field(default_factory=dict)

    @property
    def overall_highest_severity(self) -> str | None:
        """Highest severity across every completed target's findings.

        Mirrors `CLIScanResult.highest_severity`'s semantics one level
        up: None if no completed target had any severity-bearing
        finding at all (which includes the case where every target
        errored -- there's nothing to report a severity for).
        """
        severities = [
            s for s in self.per_target_highest_severity.values() if s in _SEVERITY_ORDER
        ]
        if not severities:
            return None
        return max(severities, key=_SEVERITY_ORDER.index)


def summarize_batch(results: dict[str, "CLIScanResult | Exception"]) -> BatchScanSummary:
    """Aggregate a batch run's per-target outcomes into one summary.

    `results` maps each target string to either its completed
    `CLIScanResult` or the `Exception` raised while trying to scan it.
    One bad target must not take down the whole batch -- this function
    doesn't run anything itself, it just tallies whatever the caller's
    loop already collected (see the proposed `scan-batch` command in
    HANDOFF_cliB_batch.md for that loop, which is expected to
    try/except per-target and pass both outcomes in here).

    Pure, no I/O -- fully testable with synthetic data.
    """
    completed = 0
    errored = 0
    total_findings = 0
    per_target_severity: dict[str, str | None] = {}
    errored_details: dict[str, str] = {}

    for target, outcome in results.items():
        if isinstance(outcome, Exception):
            errored += 1
            errored_details[target] = str(outcome)
            continue

        completed += 1
        total_findings += len(outcome.all_findings)
        per_target_severity[target] = outcome.highest_severity

    return BatchScanSummary(
        total_targets=len(results),
        completed_targets=completed,
        errored_targets=errored,
        total_findings=total_findings,
        per_target_highest_severity=per_target_severity,
        errored_target_details=errored_details,
    )
