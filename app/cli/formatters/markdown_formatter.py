"""Markdown formatter -- readable both as a rendered GitHub PR comment/
issue body and as plain text via `cat` in a terminal.

Structure, top to bottom:
  1. A metadata table (target, resolved IP, scan window, highest
     severity).
  2. Findings grouped by severity, critical/high first, each severity
     group as its own subsection with one Markdown table of findings
     (module, category, title, affected URL, parameter). Severities
     with zero findings are omitted entirely rather than printed as
     an empty section -- an empty "### Critical" heading followed by
     nothing reads as a rendering bug, not a real "zero critical
     findings" signal (that signal is better carried by the metadata
     table's highest_severity / the module-status table's summary).
  3. A module-status table at the bottom (module name, status, finding
     count, one-line summary/error).

No embedded HTML. The only structural risk in hand-built Markdown
tables is a `|` character inside a cell breaking the table -- finding
titles/descriptions/URLs are attacker-influenced (they come from a
scanned target), so every cell value is escaped before being placed
in a table cell (see `_escape_cell`).

GATEKEEPER NOTE (added during round-2 integration, not part of the
original Session B submission): each severity table's finding rows
now include a `Fingerprint` column, via `app.cli.fingerprint.fingerprint_for`
-- the round-2 prompt for this formatter said fingerprinting was
mandatory ("use it directly... this is no longer optional/stubbed"),
but the submitted file didn't wire it in. Added here rather than sent
back, since the real fingerprint.py file was already available and the
change is small/mechanical -- see HANDOFF_cliB_integration.md's
"Deviations from Session B's own submissions" section for the full
account of why this was fixed in place instead of flagged-only.
"""

from __future__ import annotations

import json

from app.cli.fingerprint import fingerprint_for
from app.cli.formatters.base import OutputFormatter
from app.cli.models import CLIScanResult

# Critical/high first, matching every other formatter's convention in
# this codebase (see sarif_formatter.py's rationale comment and
# exit_codes.py's severity order) -- the reader's attention should hit
# the worst news first, not scroll past four sections to find it.
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

_SEVERITY_LABELS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}


def _escape_cell(value: str | None) -> str:
    """Make a value safe to place inside a Markdown table cell.

    Table cells break on a literal, un-escaped `|` (GitHub and most
    other Markdown renderers use it as the column separator with no
    quoting mechanism), and a literal newline inside a cell also
    breaks the table structure. Both are realistic here since finding
    titles/descriptions/URLs are derived from a scanned target, which
    is not a trusted input source.
    """
    if value is None:
        return ""
    return str(value).replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")


# raw_data can be large (a deep port_scanner run's tcp_results spans
# thousands of per-port verification entries) -- capped for a plain
# `cat` reader's sake the same way sarif/html formatters cap it.
# json_formatter.py remains the one untruncated exposure, since it's
# this CLI's machine-consumption format.
_MAX_LIST_ITEMS = 15


def _truncate_raw_data(value, max_list_items: int = _MAX_LIST_ITEMS):
    if isinstance(value, list):
        truncated = [_truncate_raw_data(item, max_list_items) for item in value[:max_list_items]]
        omitted = len(value) - max_list_items
        if omitted > 0:
            truncated.append(f"... {omitted} more item(s) omitted (truncated for readability) ...")
        return truncated
    if isinstance(value, dict):
        return {k: _truncate_raw_data(v, max_list_items) for k, v in value.items()}
    return value


class MarkdownFormatter(OutputFormatter):
    name = "markdown"

    def render(self, result: CLIScanResult) -> str:
        lines: list[str] = []

        lines.append(f"# Scan Report: {_escape_cell(result.target_value)}")
        lines.append("")
        lines.extend(self._render_metadata_table(result))
        lines.append("")
        lines.extend(self._render_findings_sections(result))
        lines.append("")
        lines.extend(self._render_module_status_table(result))
        lines.append("")
        lines.extend(self._render_module_details(result))

        return "\n".join(lines) + "\n"

    def _render_metadata_table(self, result: CLIScanResult) -> list[str]:
        highest = result.highest_severity or "none"
        return [
            "| Field | Value |",
            "| --- | --- |",
            f"| Target | {_escape_cell(result.target_value)} |",
            f"| Target type | {_escape_cell(result.target_type)} |",
            f"| Resolved IP | {_escape_cell(result.resolved_ip)} |",
            f"| Started | {_escape_cell(result.started_at.isoformat())} |",
            f"| Finished | {_escape_cell(result.finished_at.isoformat())} |",
            f"| Highest severity | {_escape_cell(highest)} |",
            f"| Completion status | {_escape_cell(result.completion_status)} |",
            f"| Failed modules | {len(result.failed_modules)} |",
            f"| Overall risk score | {_escape_cell(str(result.overall_risk_score)) if result.overall_risk_score is not None else 'n/a'} |",
            f"| Total findings | {len(result.all_findings)} |",
        ]

    def _render_findings_sections(self, result: CLIScanResult) -> list[str]:
        # Build module association up front the same way csv_formatter
        # does -- FindingCandidate has no module_name of its own.
        findings_by_severity: dict[str, list[tuple[str, object]]] = {
            sev: [] for sev in _SEVERITY_ORDER
        }
        for module_result in result.module_results:
            for finding in module_result.findings:
                bucket = findings_by_severity.get(finding.severity)
                if bucket is not None:
                    bucket.append((module_result.module_name, finding))
                # A finding with an out-of-vocabulary severity string
                # is silently omitted from the grouped sections rather
                # than crashing the whole report -- it's still counted
                # in "Total findings" above and still present in the
                # module-status table's per-module data below.

        lines: list[str] = ["## Findings"]
        any_findings = any(findings_by_severity[sev] for sev in _SEVERITY_ORDER)
        if not any_findings:
            lines.append("")
            lines.append("No findings.")
            return lines

        for severity in _SEVERITY_ORDER:
            bucket = findings_by_severity[severity]
            if not bucket:
                continue
            lines.append("")
            lines.append(f"### {_SEVERITY_LABELS[severity]} ({len(bucket)})")
            lines.append("")
            lines.append("| Module | Rule | Lifecycle | Category | Title | Affected URL | Parameter | Fingerprint |")
            lines.append("| --- | --- | --- | --- | --- | --- | --- |")
            for module_name, finding in bucket:
                lines.append(
                    "| {module} | {rule} | {lifecycle} | {category} | {title} | {url} | {param} | {fp} |".format(
                        module=_escape_cell(module_name),
                        rule=_escape_cell(finding.rule_id), lifecycle=_escape_cell(finding.lifecycle),
                        category=_escape_cell(finding.category),
                        title=_escape_cell(finding.title),
                        url=_escape_cell(finding.affected_url),
                        param=_escape_cell(finding.parameter_name),
                        fp=_escape_cell(fingerprint_for(module_name, finding)),
                    )
                )

        return lines

    def _render_module_status_table(self, result: CLIScanResult) -> list[str]:
        lines = [
            "## Module Status",
            "",
            "| Module | Status | Findings | Summary |",
            "| --- | --- | --- | --- |",
        ]
        for module_result in result.module_results:
            summary_text = module_result.error_message or module_result.summary or ""
            lines.append(
                "| {module} | {status} | {count} | {summary} |".format(
                    module=_escape_cell(module_result.module_name),
                    status=_escape_cell(str(module_result.status)),
                    count=len(module_result.findings),
                    summary=_escape_cell(summary_text),
                )
            )
        return lines

    def _render_module_details(self, result: CLIScanResult) -> list[str]:
        """One `### Module details` subsection per module with real
        raw_data, in a fenced code block -- readable in a plain `cat`
        (unlike a single-line JSON blob) and renders as a proper code
        block on GitHub. A module with zero findings can still have
        genuinely useful raw_data (open ports, captured headers,
        detected technologies) -- omitting it entirely would make a
        clean module look like it gathered no evidence at all.
        """
        modules_with_data = [m for m in result.module_results if m.raw_data]
        if not modules_with_data:
            return []

        lines: list[str] = ["## Module Details"]
        for m in modules_with_data:
            truncated = _truncate_raw_data(m.raw_data)
            pretty = json.dumps(truncated, indent=2, default=str)
            # raw_data can contain target-controlled string content
            # (e.g. header_scanner's raw_data includes the target's
            # own actual response header values). A malicious target
            # could include a literal ``` sequence to try to break out
            # of the fence and inject arbitrary Markdown/rendered
            # content below it -- guard the same way CommonMark itself
            # recommends: pick a fence at least one backtick longer
            # than the longest backtick run actually present in the
            # content, so the content can never prematurely close it.
            longest_run = 0
            run = 0
            for ch in pretty:
                run = run + 1 if ch == "`" else 0
                longest_run = max(longest_run, run)
            fence = "`" * max(3, longest_run + 1)

            lines.append("")
            lines.append(f"### Module details: {_escape_cell(m.module_name)}")
            lines.append("")
            lines.append(f"{fence}json")
            lines.append(pretty)
            lines.append(fence)
        return lines
