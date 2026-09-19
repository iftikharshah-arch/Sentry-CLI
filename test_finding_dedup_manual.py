import json
from pathlib import Path

from app.engine.finding_dedup import deduplicate_module_results
from app.engine.scanners.base import FindingCandidate, ModuleResult, ModuleStatus


payload = json.loads(Path("tests/fixtures/dedup/dedup_fixture.json").read_text(encoding="utf-8"))
modules = []
for record in payload["input_findings"]:
    values = {key: value for key, value in record.items() if key in FindingCandidate.__dataclass_fields__}
    if record.get("cve_id"):
        values["response_evidence"] = {"cve_id": record["cve_id"]}
    finding = FindingCandidate(**values)
    finding.root_cause_key = record.get("root_cause_key")
    modules.append(ModuleResult(record["module_name"], ModuleStatus.SUCCESS, findings=[finding]))

result = deduplicate_module_results(modules)
findings = [finding for module in result for finding in module.findings]
assert len(findings) == 9, len(findings)
assert sum(len(finding.corroborated_by) for finding in findings) == 4
assert len([f for f in findings if f.category == "sql_injection"]) == 2
assert len([f for f in findings if (f.response_evidence or {}).get("cve_id")]) == 2
print("4/4 dedup fixture assertions passed")
