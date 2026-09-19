"""
Local, contract-compliant reference implementations of the round-2
modules this sandbox doesn't have (app.cli.fingerprint,
app.cli.suppression, app.cli.throttle, app.cli.batch -- Prompts 1, 2,
4, 5 respectively, run in parallel sessions this one has no access to).

Each test file in this directory tries to import the REAL module first
and only falls back to the matching stub here on ImportError. This
means:
  - Right now (this sandbox, solo), every round-2 test executes for
    real against these stubs -- not skipped, not merely reasoned
    through.
  - Once the gatekeeper integrates the real Prompt 1/2/4/5 files, the
    exact same test files should start exercising the real
    implementations automatically, with zero edits needed, PROVIDED
    the real implementations satisfy the same documented contracts
    these stubs were built from (see each prompt's exact signature).

These stubs are deliberately minimal, not part of the CLI product --
they exist only so this test suite can execute for real today. Do not
wire these into app/cli/main.py or ship them; the gatekeeper should
confirm each real module lands and satisfies the behavioral tests, not
adopt these stub bodies as the real implementation.

KNOWN LIMITATION (see HANDOFF_cliB_tests.md): exception TYPE identity
can't be verified against real modules I don't have -- each real
prompt was told to "define your own exception type" for its error
cases, and I can't know that class's name in advance. Tests that need
to assert something was raised on an error path use `pytest.raises
(Exception)` (broad) rather than a specific class, EXCEPT where the
stub's own exception class is used, which is noted per-test.
"""

from __future__ import annotations

import hashlib
import tomllib
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path

from app.cli.models import CLIScanResult
from app.engine.scanners.base import FindingCandidate


# ---------------------------------------------------------------------------
# Prompt 1 contract: app.cli.fingerprint.fingerprint_for


def fingerprint_for(module_name: str, finding: FindingCandidate) -> str:
    """Stub matching Prompt 1's documented canonicalization scheme:
    (module_name, category, title, affected_url, parameter_name),
    lowercased, pipe-joined, sha256, truncated to 16 hex chars.
    Deliberately excludes severity/description -- those can change on
    a re-scan of the "same" underlying issue without it becoming a
    new finding."""
    parts = [
        module_name or "",
        finding.category or "",
        finding.title or "",
        finding.affected_url or "",
        finding.parameter_name or "",
    ]
    canonical = "|".join(parts).lower()
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Prompt 2 contract: app.cli.suppression


class SuppressionError(Exception):
    """Stub's own exception type -- the real Prompt 2 module defines
    its own name for this; the gatekeeper should reconcile."""


@dataclass
class SuppressionEntry:
    fingerprint: str
    reason: str
    added: str | None = None
    expires: str | None = None


@dataclass
class SuppressionOutcome:
    result: CLIScanResult
    suppressed_count: int
    expired_shown_count: int


def load_suppressions(path: Path | None = None) -> list[SuppressionEntry]:
    target = path or (Path.home() / ".vulnscan" / "suppressions.toml")
    if not target.exists():
        return []
    try:
        data = tomllib.loads(target.read_text())
    except tomllib.TOMLDecodeError as exc:
        raise SuppressionError(f"Malformed suppression file {target}: {exc}") from exc

    entries = []
    for item in data.get("suppressions", []):
        entries.append(
            SuppressionEntry(
                fingerprint=item["fingerprint"],
                reason=item.get("reason", ""),
                added=item.get("added"),
                expires=item.get("expires"),
            )
        )
    return entries


def _is_expired(entry: SuppressionEntry, today: date) -> bool:
    if not entry.expires:
        return False
    try:
        return date.fromisoformat(entry.expires) < today
    except ValueError:
        return False


def apply_suppressions(
    result: CLIScanResult,
    suppressions: list[SuppressionEntry],
    *,
    today: date | None = None,
) -> SuppressionOutcome:
    today = today or date.today()
    active_fps = {e.fingerprint for e in suppressions if not _is_expired(e, today)}
    expired_fps = {e.fingerprint for e in suppressions if _is_expired(e, today)}

    suppressed_count = 0
    expired_shown_count = 0
    new_module_results = []
    for mr in result.module_results:
        kept = []
        for finding in mr.findings:
            fp = fingerprint_for(mr.module_name, finding)
            if fp in active_fps:
                suppressed_count += 1
                continue
            if fp in expired_fps:
                expired_shown_count += 1
            kept.append(finding)
        new_module_results.append(replace(mr, findings=kept))

    new_result = replace(result, module_results=new_module_results)
    return SuppressionOutcome(
        result=new_result,
        suppressed_count=suppressed_count,
        expired_shown_count=expired_shown_count,
    )


# ---------------------------------------------------------------------------
# Prompt 4 contract: app.cli.throttle.RateLimiter


class RateLimiter:
    """Stub token-bucket rate limiter matching Prompt 4's documented
    interface: __init__(requests_per_second), async acquire()."""

    def __init__(self, requests_per_second: float) -> None:
        if requests_per_second <= 0:
            raise ValueError("requests_per_second must be > 0")
        self._interval = 1.0 / requests_per_second
        self._last_acquire: float | None = None

    async def acquire(self) -> None:
        import asyncio
        import time

        now = time.monotonic()
        if self._last_acquire is not None:
            elapsed = now - self._last_acquire
            wait_for = self._interval - elapsed
            if wait_for > 0:
                await asyncio.sleep(wait_for)
        self._last_acquire = time.monotonic()


# ---------------------------------------------------------------------------
# Prompt 5 contract: app.cli.batch


class TargetsFileError(Exception):
    """Stub's own exception type for batch-parsing errors."""


DEFAULT_MAX_CIDR_HOSTS = 4096


def parse_targets_file(path: Path, *, max_cidr_hosts: int = DEFAULT_MAX_CIDR_HOSTS) -> list[str]:
    import ipaddress

    targets: list[str] = []
    for raw_line in path.read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            network = ipaddress.ip_network(line, strict=False)
        except ValueError:
            targets.append(line)
            continue
        if network.num_addresses > max_cidr_hosts:
            raise TargetsFileError(
                f"CIDR range {line} expands to {network.num_addresses} hosts, "
                f"exceeding the cap of {max_cidr_hosts}"
            )
        # network.hosts() already excludes network/broadcast for larger
        # networks and correctly yields the single address for /31,/32
        # (Python's ipaddress special-cases point-to-point/host networks).
        targets.extend(str(ip) for ip in network.hosts())
    return targets


@dataclass
class BatchScanSummary:
    total_targets: int
    completed: int
    failed: int
    total_findings: int
    failed_targets: list[str]


def summarize_batch(results: dict) -> BatchScanSummary:
    completed = 0
    failed = 0
    total_findings = 0
    failed_targets = []
    for target, outcome in results.items():
        if isinstance(outcome, Exception):
            failed += 1
            failed_targets.append(target)
        else:
            completed += 1
            total_findings += len(outcome.all_findings)
    return BatchScanSummary(
        total_targets=len(results),
        completed=completed,
        failed=failed,
        total_findings=total_findings,
        failed_targets=failed_targets,
    )
