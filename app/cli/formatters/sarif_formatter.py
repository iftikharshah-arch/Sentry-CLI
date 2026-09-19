"""
SARIF 2.1.0 formatter -- the format GitHub code scanning and most CI
security dashboards (GitLab, Azure DevOps, generic SARIF viewers)
consume for upload as a check-run/annotations source.

Structure: one "run" per scan (this tool, this invocation), one
SARIF "rule" per distinct finding category seen (so a dashboard can
group/filter by rule the way it groups by CWE/check-id for SAST
tools), and one "result" per finding, referencing its rule by id.

Severity mapping (FindingCandidate.severity -> SARIF result.level):
    info, low       -> "note"
    medium          -> "warning"
    high, critical  -> "error"

Rationale: SARIF's `level` enum only has four values (none, note,
warning, error -- "none" is reserved for informational/suppressed
results in most consumers' UIs and would bury real findings, so it's
not used here). There is no single standard mapping from five DAST
severity levels onto four SARIF levels; this scanner already treats
"critical" and "high" as the two levels that should block/fail a
build (see app/cli/exit_codes.py's default --fail-on candidates), so
collapsing them both to "error" keeps a SARIF-consuming CI gate's
behavior consistent with the scanner's own severity semantics, rather
than splitting critical from high on the level a dashboard uses to
sort/group by default. "info" and "low" are both sub-actionable
noise-reduction tiers, so they collapse to "note" for the same reason.
"medium" sits alone at "warning", matching how most CI SARIF gates
already treat "warning" as "worth a human look, not a hard fail".
"""

from __future__ import annotations

import json

from app.cli.fingerprint import fingerprint_for
from app.cli.formatters.base import OutputFormatter
from app.cli.models import CLIScanResult

SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"

TOOL_NAME = "vulnscan"
TOOL_INFORMATION_URI = "https://github.com/vulnscan/vulnscan"

# raw_data (round 3, Prompt 1) has no first-class SARIF slot -- results
# are per-finding, raw_data is per-module. `run.properties` is the same
# already-precedented extension point round 2's fingerprint diff used
# for scan-level metadata, so module_raw_data is added there too,
# keyed by module_name, rather than inventing a nonstandard element.
#
# Truncated (unlike json_formatter.py, which is deliberately
# untruncated -- see that file's SCHEMA_VERSION v3 comment): a deep
# port_scanner run can produce tens of thousands of tcp_results
# entries, and SARIF files are consumed by tools (GitHub code
# scanning in particular) with real per-file size limits -- embedding
# an unbounded payload here risks the entire SARIF upload being
# rejected, not just this one field being large. `_MAX_LIST_ITEMS`
# caps any list found anywhere inside a module's raw_data; a truncated
# list gets a trailing marker string noting how many items were
# dropped, so a reader isn't left wondering whether the list was
# actually short or was cut.
_MAX_LIST_ITEMS = 20


def _truncate_raw_data(value, max_list_items: int = _MAX_LIST_ITEMS):
    """Recursively cap list length anywhere inside a raw_data structure.
    Dicts/scalars pass through unchanged; only lists longer than
    `max_list_items` are shortened, with a marker noting the omitted
    count appended so truncation is visible, not silent.
    """
    if isinstance(value, list):
        truncated = [_truncate_raw_data(item, max_list_items) for item in value[:max_list_items]]
        omitted = len(value) - max_list_items
        if omitted > 0:
            truncated.append(f"... {omitted} more item(s) omitted (truncated for SARIF output size) ...")
        return truncated
    if isinstance(value, dict):
        return {k: _truncate_raw_data(v, max_list_items) for k, v in value.items()}
    return value


_SEVERITY_TO_LEVEL = {
    "info": "note",
    "low": "note",
    "medium": "warning",
    "high": "error",
    "critical": "error",
}
_DEFAULT_LEVEL = "warning"  # used only if an unexpected severity string slips through


class SARIFFormatter(OutputFormatter):
    name = "sarif"

    def render(self, result: CLIScanResult) -> str:
        rules_by_id: dict[str, dict] = {}
        sarif_results: list[dict] = []

        for module_result in result.module_results:
            module_name = module_result.module_name
            for finding in module_result.findings:
                rule_id = finding.rule_id or finding.category

                if rule_id not in rules_by_id:
                    rules_by_id[rule_id] = {
                        "id": rule_id,
                        "name": rule_id,
                        "shortDescription": {"text": finding.title},
                        "fullDescription": {"text": finding.description},
                        "defaultConfiguration": {
                            "level": _SEVERITY_TO_LEVEL.get(finding.severity, _DEFAULT_LEVEL)
                        },
                    }

                sarif_result: dict = {
                    "ruleId": rule_id,
                    "level": _SEVERITY_TO_LEVEL.get(finding.severity, _DEFAULT_LEVEL),
                    "message": {"text": finding.description or finding.title},
                    "partialFingerprints": {
                        "vulnscanFingerprint/v1": fingerprint_for(module_name, finding)
                    },
                    "properties": {
                        "module": module_name,
                        "category": finding.category,
                        "title": finding.title,
                        "description": finding.description,
                        "affected_url": finding.affected_url,
                        "severity": finding.severity,
                        "confidence": finding.confidence,
                        "parameter_name": finding.parameter_name,
                        "fingerprint": fingerprint_for(module_name, finding),
                        "lifecycle": finding.lifecycle,
                        "rule_version": finding.rule_version,
                        "location_kind": finding.location.kind if finding.location else None,
                        "location_value": finding.location.value if finding.location else None,
                    },
                }

                if finding.affected_url:
                    sarif_result["locations"] = [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.affected_url}
                            }
                        }
                    ]

                sarif_results.append(sarif_result)

        sarif_doc = {
            "$schema": SARIF_SCHEMA_URI,
            "version": SARIF_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": TOOL_NAME,
                            "informationUri": TOOL_INFORMATION_URI,
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "properties": {
                        "target_value": result.target_value,
                        "target_type": result.target_type,
                        "resolved_ip": result.resolved_ip,
                        "started_at": result.started_at.isoformat(),
                        "finished_at": result.finished_at.isoformat(),
                        "highest_severity": result.highest_severity,
                        "completion_status": result.completion_status,
                        "failed_module_count": len(result.failed_modules),
                        "risk_score_provenance": result.risk_score_provenance,
                        "module_raw_data": {
                            m.module_name: _truncate_raw_data(m.raw_data)
                            for m in result.module_results
                        },
                    },
                    "results": sarif_results,
                }
            ],
        }

        return json.dumps(sarif_doc, indent=2, default=str)
