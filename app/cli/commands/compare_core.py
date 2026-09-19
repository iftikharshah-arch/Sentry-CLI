"""
Pure logic backing `vulnscan compare`.

Zero non-stdlib imports, same rationale as history_core.py: testable
without the `cli` optional-dependency group installed. app/cli/commands/
compare.py is the thin typer wrapper around `compare_reports`.

Both input reports are expected to be JSONFormatter's output shape
(schema_version 1 -- see app/cli/formatters/json_formatter.py): a dict
with a top-level "modules" list, each module a dict with "module_name"
and "findings" (a list of FindingCandidate-shaped dicts).

Identity key: a finding's stable "fingerprint" (app/cli/fingerprint.py,
round 2 Prompt 1), preferred whenever present, falling back to the
original (module_name, category, title, affected_url) 4-tuple
heuristic otherwise. There is no finding ID stored anywhere upstream
of this CLI (FindingCandidate has none, and the DB layer's finding IDs
aren't part of this CLI's JSON at all) -- the fingerprint is a
derived, computed identity string, not a schema addition, and is a
materially better approximation of "the same finding" than the
4-tuple heuristic alone: it's immune to a finding's title/description
wording changing between runs (see fingerprint.py's own rationale for
which fields are/aren't included).

BOTH indexes (fingerprint-keyed and heuristic-keyed) are always built
for every report, and matching is done PER-FINDING, trying fingerprint
first and falling back to the heuristic -- not per-report -- so a
mixed-vintage before/after pair (e.g. "before" is a report saved
before this feature existed, with no "fingerprint" key at all, and
"after" is a fresh report that has one) still matches correctly. An
earlier design that picked one key type per report broke exactly that
case: a genuinely unchanged finding across an old/new report pair
would show up as both "new" and "resolved" instead of "unchanged",
since the old report's 4-tuple key and the new report's fingerprint
key never overlap. The heuristic is still a heuristic where it applies
(same caveats as before: two genuinely different findings sharing all
four heuristic fields would collapse into one match) -- fingerprinting
narrows, but does not eliminate, that class of ambiguity for reports
where one side predates fingerprints.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FindingKey = tuple[Any, Any, Any, Any]


class CompareReportError(Exception):
    """Raised for an unreadable/malformed report path -- caught by the
    typer wrapper to print a clean message instead of a traceback."""


def load_report(path: Path) -> dict:
    try:
        text = path.read_text()
    except OSError as exc:
        raise CompareReportError(f"Can't read {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CompareReportError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or "modules" not in data:
        raise CompareReportError(
            f"{path} doesn't look like a CLI scan report (no top-level 'modules')."
        )
    return data


def _heuristic_key(module_name: Any, finding: dict) -> FindingKey:
    return (
        module_name,
        finding.get("category"),
        finding.get("title"),
        finding.get("affected_url"),
    )


def _findings_by_key(report: dict) -> tuple[dict[str, dict], dict[FindingKey, dict]]:
    """Index a report's findings BOTH ways: by fingerprint (only for
    findings that have one) and by the 4-tuple heuristic (always, for
    every finding -- the fallback when a fingerprint match misses,
    e.g. a mixed-vintage before/after pair)."""
    by_fingerprint: dict[str, dict] = {}
    by_heuristic: dict[FindingKey, dict] = {}
    for module in report.get("modules", []):
        module_name = module.get("module_name")
        for finding in module.get("findings", []):
            heuristic_key = _heuristic_key(module_name, finding)
            # If a report somehow contains an exact-duplicate key, keep
            # the first occurrence -- silently overwriting would hide
            # the fact that the source report had a duplicate at all,
            # but that's a report-quality issue outside compare's job.
            by_heuristic.setdefault(heuristic_key, finding)

            fingerprint = finding.get("fingerprint")
            if fingerprint:
                by_fingerprint.setdefault(fingerprint, finding)
    return by_fingerprint, by_heuristic


def _is_matched(
    finding: dict,
    module_name: Any,
    by_fingerprint: dict[str, dict],
    by_heuristic: dict[FindingKey, dict],
) -> bool:
    """Is `finding` (from one report) present in the OTHER report's
    indexes? Fingerprint match wins when possible; falls back to the
    heuristic key so an old (pre-fingerprint) report on either side of
    the comparison still matches correctly."""
    fingerprint = finding.get("fingerprint")
    if fingerprint and fingerprint in by_fingerprint:
        return True
    return _heuristic_key(module_name, finding) in by_heuristic


def _module_findings(report: dict):
    for module in report.get("modules", []):
        module_name = module.get("module_name")
        for finding in module.get("findings", []):
            yield module_name, finding


def compare_reports(report_before: dict, report_after: dict) -> dict[str, list[dict]]:
    """Diff two CLIScanResult JSON payloads.

    Returns {"new": [...], "resolved": [...], "unchanged": [...]},
    each a list of finding dicts (the "after" copy for new/unchanged,
    the "before" copy for resolved, since that's the only copy that
    still exists).
    """
    before_by_fp, before_by_heuristic = _findings_by_key(report_before)
    after_by_fp, after_by_heuristic = _findings_by_key(report_after)

    new = [
        finding
        for module_name, finding in _module_findings(report_after)
        if not _is_matched(finding, module_name, before_by_fp, before_by_heuristic)
    ]
    resolved = [
        finding
        for module_name, finding in _module_findings(report_before)
        if not _is_matched(finding, module_name, after_by_fp, after_by_heuristic)
    ]
    unchanged = [
        finding
        for module_name, finding in _module_findings(report_after)
        if _is_matched(finding, module_name, before_by_fp, before_by_heuristic)
    ]

    return {"new": new, "resolved": resolved, "unchanged": unchanged}
