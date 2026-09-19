"""
CLI scaffold (Phase 0) -- the stable contract for all CLI feature work.

`CLIScanResult` is to CLI formatters/features what `ScanContext`/
`ModuleResult` are to scanner modules: a single, stable shape everyone
downstream builds against instead of passing raw module-result lists
around. Do not add DB/FastAPI imports here -- this package follows the
same boundary app/engine/ does (see app/engine/runner.py's docstring):
CLI code may import from app.engine.*, never app.db/app.api/app.models/
app.repositories/SQLAlchemy/FastAPI.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from app.engine.scanners.base import ModuleResult


@dataclass
class CLIScanResult:
    """Everything a formatter, the history feature, or `compare` needs.

    Deliberately flat and serializable: every field is a primitive,
    a datetime, or a list of the engine's own dataclasses (which are
    themselves primitive-only -- see app/engine/scanners/base.py).
    """

    target_value: str
    target_type: str  # 'domain' | 'ip'
    resolved_ip: str
    started_at: datetime
    finished_at: datetime
    module_results: list[ModuleResult] = field(default_factory=list)
    overall_risk_score: float | None = None
    risk_score_provenance: dict | None = None

    @property
    def completion_status(self) -> str:
        """Complete only when every selected module result succeeded."""
        if not self.module_results:
            return "failed"
        failures = [item for item in self.module_results if str(item.status) == "failure"]
        if not failures:
            return "complete"
        return "failed" if len(failures) == len(self.module_results) else "partial"

    @property
    def failed_modules(self) -> list[ModuleResult]:
        return [item for item in self.module_results if str(item.status) == "failure"]

    @property
    def all_findings(self) -> list:
        """Flattened findings across every module, in module-run order."""
        findings = []
        for result in self.module_results:
            findings.extend(result.findings)
        return findings

    @property
    def highest_severity(self) -> str | None:
        """Highest severity across all findings, or None if there are none.

        Used by the CI exit-code feature (severity threshold) and by
        formatters that want a one-line summary -- defined once here
        rather than reimplemented per-feature.
        """
        order = ["info", "low", "medium", "high", "critical"]
        severities = [f.severity for f in self.all_findings if f.severity in order]
        if not severities:
            return None
        return max(severities, key=order.index)
