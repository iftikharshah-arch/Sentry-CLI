"""
Suppression / baseline support for the CLI (CLI professionalization,
round 2, Prompt 2).

Lets a user mark a specific, known finding as accepted risk or a false
positive so it stops showing up in `scan` output and stops tripping
`--fail-on`, without the underlying vulnerability class being silenced
for every target forever (suppression is keyed to one exact finding's
fingerprint, not a category/severity-wide mute).

Suppression file, default ``~/.vulnscan/suppressions.toml`` (or an
explicit path passed by the caller), schema:

    [[suppressions]]
    fingerprint = "..."          # from app.cli.fingerprint.fingerprint_for
    reason = "Accepted risk -- ticket JIRA-1234"
    added = "2026-08-18"          # ISO date (YYYY-MM-DD), informational
                                   # only -- never used to decide whether
                                   # an entry is active
    expires = "2026-12-01"        # optional ISO date

Every entry needs `fingerprint` and `reason`. `added` and `expires` are
both optional strings and are never parsed into `date` objects here --
this module only ever compares `expires` as an ISO 8601 (YYYY-MM-DD)
string against `datetime.now(timezone.utc).date().isoformat()`, which
is safe for lexicographic comparison specifically because both sides
are zero-padded ISO 8601 dates. `added` is carried through purely for
a human reading the file/an audit trail; nothing in this module reads
it.

FINGERPRINT CONTRACT: this module imports `fingerprint_for` from
`app.cli.fingerprint` (Prompt 1's deliverable). If the real module
isn't present in a given sandbox, stub it locally with the identical
signature (`def fingerprint_for(module_name: str, finding:
FindingCandidate) -> str`) per the shared task brief -- see this
repo's app/cli/fingerprint.py for exactly such a stub used to develop
and test this file. suppression.py's own behavior does not depend on
which canonicalization scheme fingerprint_for uses internally, only on
the fact that it is deterministic and stable for "the same finding".

## Why an expired entry is NOT suppressing (fail-open)

An expired suppression is treated as if it were not present at all --
the finding is shown and can still trip --fail-on. The alternative
(continuing to hide a finding whose accepted-risk window has lapsed)
would let a scanner silently stay quiet about something a team
explicitly said they'd revisit by a given date. Silently extending a
suppression past its stated expiry is exactly the kind of "the tool
went quiet and nobody noticed" failure mode a security scanner must
not have by default. Expired entries are still reported in the
returned `SuppressionOutcome` (as `expired_count`) so the CLI can print
something like "1 expired-and-shown" instead of the expiry being
invisible.

No app.db/app.api/SQLAlchemy/FastAPI imports here, consistent with the
rest of app/cli/.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import tomllib

from app.cli.fingerprint import fingerprint_for
from app.cli.models import CLIScanResult
from app.engine.scanners.base import FindingCandidate, ModuleResult

DEFAULT_SUPPRESSIONS_PATH = Path.home() / ".vulnscan" / "suppressions.toml"


class SuppressionError(Exception):
    """Raised for a suppression file that exists but can't be parsed.

    Same convention as app.cli.config.ConfigError: deliberately a
    plain, catchable exception rather than letting tomllib.TOMLDecodeError
    (or a KeyError from a malformed [[suppressions]] entry) leak out
    raw. main.py can catch this and print a clean
    typer.echo(..., err=True) + typer.Exit(code=2), matching how
    --config's malformed-TOML case is already handled.
    """


@dataclass
class SuppressionEntry:
    fingerprint: str
    reason: str
    added: str | None = None
    expires: str | None = None

    def is_expired(self, *, as_of: str | None = None) -> bool:
        """True if `expires` is set and is on/before `as_of` (default: today, UTC).

        `as_of` is accepted as an explicit override purely so tests
        don't depend on wall-clock time; callers outside tests should
        leave it as None.
        """
        if self.expires is None:
            return False
        today = as_of if as_of is not None else datetime.now(timezone.utc).date().isoformat()
        # Lexicographic comparison is correct here because both sides
        # are zero-padded ISO 8601 (YYYY-MM-DD) strings -- no date
        # parsing needed, and it fails loudly (a plain string compare
        # against a non-ISO value just won't match anything, it won't
        # raise) rather than needing extra validation machinery for a
        # field that's already documented as ISO-only.
        return self.expires <= today


@dataclass
class SuppressionOutcome:
    """Result of applying a suppression list to a CLIScanResult.

    `filtered_result` is a NEW CLIScanResult (module_results are
    rebuilt with actively-suppressed findings removed from each
    ModuleResult's `findings` list; nothing else about the result is
    mutated) -- the original `CLIScanResult` passed to
    `apply_suppressions` is never mutated in place, so a caller that
    kept a reference to it still sees the unfiltered scan.

    Only *actively* suppressed findings are removed. Expired-entry
    matches and non-matching entries never remove anything.
    """

    filtered_result: CLIScanResult
    active_count: int = 0
    expired_count: int = 0
    unmatched_entries: list[str] = field(default_factory=list)

    @property
    def total_suppressed(self) -> int:
        return self.active_count

    def summary_line(self) -> str:
        """One-line human summary, e.g. matching the brief's example:

        "3 findings suppressed (2 active, 1 expired-and-shown)"

        Uses `active_count` for both the headline total and the
        breakdown -- "suppressed" in the headline number always means
        "actually removed from output", never counting expired matches
        (which were shown, not suppressed).
        """
        return (
            f"{self.active_count} finding{'s' if self.active_count != 1 else ''} suppressed "
            f"({self.active_count} active, {self.expired_count} expired-and-shown)"
        )


def load_suppressions(path: Path | None = None) -> list[SuppressionEntry]:
    """Load suppression entries from a TOML file.

    Args:
        path: Explicit suppression file path (e.g. from a
            --suppressions flag). If None, uses
            DEFAULT_SUPPRESSIONS_PATH (~/.vulnscan/suppressions.toml).

    Returns:
        A list of SuppressionEntry, in file order. If the file doesn't
        exist, returns [] -- a missing suppression file is the
        expected common case (most scans have nothing suppressed yet)
        and must not be an error, matching app.cli.config.load_config's
        convention for a missing ~/.vulnscan.toml.

    Raises:
        SuppressionError: the file exists but isn't valid TOML, isn't
            readable, or contains a [[suppressions]] entry missing a
            required key (`fingerprint` or `reason`). Malformed input
            is surfaced loudly rather than silently dropped or
            silently treated as "no suppressions" -- a typo here
            should not quietly make a suppression stop applying (or,
            worse, make the whole file appear empty) with no signal
            why.
    """
    target = path if path is not None else DEFAULT_SUPPRESSIONS_PATH

    if not target.exists():
        return []

    try:
        raw_bytes = target.read_bytes()
    except OSError as exc:
        raise SuppressionError(f"Could not read suppressions file {target}: {exc}") from exc

    try:
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise SuppressionError(f"Malformed TOML in {target}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise SuppressionError(f"Suppressions file {target} is not valid UTF-8: {exc}") from exc

    raw_entries = parsed.get("suppressions", [])
    if not isinstance(raw_entries, list):
        raise SuppressionError(
            f"Malformed suppressions file {target}: 'suppressions' must be an array of tables "
            f"([[suppressions]]), got {type(raw_entries).__name__}"
        )

    entries: list[SuppressionEntry] = []
    for i, raw in enumerate(raw_entries):
        if not isinstance(raw, dict):
            raise SuppressionError(
                f"Malformed suppressions file {target}: entry {i} is not a table"
            )
        missing = [key for key in ("fingerprint", "reason") if key not in raw]
        if missing:
            raise SuppressionError(
                f"Malformed suppressions file {target}: entry {i} is missing required "
                f"field(s): {', '.join(missing)}"
            )
        entries.append(
            SuppressionEntry(
                fingerprint=raw["fingerprint"],
                reason=raw["reason"],
                added=raw.get("added"),
                expires=raw.get("expires"),
            )
        )
    return entries


def apply_suppressions(
    result: CLIScanResult, suppressions: list[SuppressionEntry]
) -> SuppressionOutcome:
    """Filter actively-suppressed findings out of `result`.

    For each module's findings, computes each finding's fingerprint
    (via fingerprint_for(module_name, finding)) and drops it from the
    rebuilt module's `findings` list if it matches an active (i.e. not
    expired) SuppressionEntry.fingerprint. Expired matches are counted
    but NOT dropped -- see module docstring's "fail-open" rationale.

    Entries whose fingerprint matches nothing in `result` are reported
    back in `unmatched_entries` (as the fingerprint strings) so a
    caller can optionally warn about stale suppression entries (e.g.
    "this fingerprint hasn't shown up in a scan in a while, consider
    removing it") -- this function itself does not warn or raise for
    that case, since an unmatched entry is completely expected any
    time you scan a target that doesn't currently have that finding.

    Does not mutate `result` or its ModuleResult/FindingCandidate
    objects in place.
    """
    # Fingerprint -> is this entry currently active (not expired)?
    active_by_fp: dict[str, bool] = {}
    for entry in suppressions:
        # If the same fingerprint appears more than once, prefer
        # "active wins" -- a stale expired duplicate should not shadow
        # a live one for the same finding.
        is_active = not entry.is_expired()
        if entry.fingerprint not in active_by_fp:
            active_by_fp[entry.fingerprint] = is_active
        else:
            active_by_fp[entry.fingerprint] = active_by_fp[entry.fingerprint] or is_active

    matched_fingerprints: set[str] = set()
    active_count = 0
    expired_count = 0

    new_module_results: list[ModuleResult] = []
    for module_result in result.module_results:
        kept_findings: list[FindingCandidate] = []
        for finding in module_result.findings:
            fp = fingerprint_for(module_result.module_name, finding)
            if fp in active_by_fp:
                matched_fingerprints.add(fp)
                if active_by_fp[fp]:
                    active_count += 1
                    continue  # drop: actively suppressed
                else:
                    expired_count += 1
                    # fall through: keep it, it's expired-and-shown
            kept_findings.append(finding)

        new_module_results.append(
            ModuleResult(
                module_name=module_result.module_name,
                status=module_result.status,
                raw_data=module_result.raw_data,
                summary=module_result.summary,
                findings=kept_findings,
                error_message=module_result.error_message,
            )
        )

    unmatched_entries = sorted(
        {entry.fingerprint for entry in suppressions} - matched_fingerprints
    )

    filtered_result = CLIScanResult(
        target_value=result.target_value,
        target_type=result.target_type,
        resolved_ip=result.resolved_ip,
        started_at=result.started_at,
        finished_at=result.finished_at,
        module_results=new_module_results,
    )

    return SuppressionOutcome(
        filtered_result=filtered_result,
        active_count=active_count,
        expired_count=expired_count,
        unmatched_entries=unmatched_entries,
    )
