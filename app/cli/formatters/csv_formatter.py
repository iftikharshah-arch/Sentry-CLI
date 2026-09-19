"""CSV formatter -- findings-only, stdlib csv module, no external deps.

Scope note (see HANDOFF_cli_csv.md for the full rationale): CSV is a
flat, tabular format. CLIScanResult carries module-level data that
doesn't fit a findings-row shape without either duplicating it onto
every row (noisy) or inventing a second table/section within one CSV
file (not standard CSV, breaks naive `csv.reader`/spreadsheet-import
consumers). This formatter therefore renders findings only. A module
that ran cleanly with zero findings, and a module that failed outright,
both simply contribute no rows -- that distinction is visible in the
`json` formatter's output, not this one. Anyone who needs module-level
status (summary/errors) alongside findings should use `--format json`.

ROUND 3, PROMPT 1 NOTE: `ModuleResult.raw_data` is deliberately NOT
exposed by this formatter, for the same reason as the module-level
status data above, made more acute: raw_data (e.g. port_scanner's
tcp_results) is not just module-level rather than finding-level, it's
also heterogeneous in SHAPE across modules (a dict of arbitrarily
nested lists/dicts that differs entirely between port_scanner,
service_scanner, header_scanner, etc.) and can be very large (a deep
port scan's per-port verification attempts can run into the thousands
of entries). CSV's one real value proposition is "one row per finding,
opens cleanly in any spreadsheet tool with a single flat schema" --
trying to flatten a large, per-module-shaped structure into that same
row format would either explode the file with thousands of rows
unrelated to any actual finding, or require a second,
differently-shaped table bolted onto the same file (breaking naive
csv.reader consumers, per the original scope note above). Every other
formatter (json/sarif/html/markdown/junit) now exposes raw_data --
`--format json` in particular exposes it fully, untruncated. `--format
csv` remains the "just the findings, as a clean flat table" option by
design, not by oversight.
"""

from __future__ import annotations

import csv
import io

from app.cli.fingerprint import fingerprint_for
from app.cli.formatters.base import OutputFormatter
from app.cli.models import CLIScanResult

# Column order is part of this formatter's contract -- documented here
# rather than left implicit, since downstream tooling (spreadsheets,
# scripts) may key off column position, not just header name.
# "fingerprint" is appended LAST (round 2, Prompt 1 -- see
# app/cli/fingerprint.py) rather than inserted mid-row, so any existing
# consumer keying off column position by index is unaffected.
FIELDNAMES = [
    "module",
    "category",
    "title",
    "severity",
    "confidence",
    "affected_url",
    "parameter_name",
    "fingerprint",
    "rule_id",
    "rule_version",
    "lifecycle",
    "location_kind",
    "location_value",
]


class CSVFormatter(OutputFormatter):
    name = "csv"

    def render(self, result: CLIScanResult) -> str:
        # Iterate module_results directly rather than result.all_findings:
        # FindingCandidate has no module_name field of its own (see
        # app/engine/scanners/base.py) -- module association only exists
        # at the ModuleResult level, so all_findings alone would lose it.
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(FIELDNAMES)

        for module_result in result.module_results:
            module_name = module_result.module_name
            for finding in module_result.findings:
                writer.writerow(
                    [
                        module_name,
                        finding.category,
                        finding.title,
                        finding.severity,
                        finding.confidence,
                        finding.affected_url,
                        finding.parameter_name,
                        fingerprint_for(module_name, finding),
                        finding.rule_id,
                        finding.rule_version,
                        finding.lifecycle,
                        finding.location.kind if finding.location else None,
                        finding.location.value if finding.location else None,
                    ]
                )

        return buffer.getvalue()
