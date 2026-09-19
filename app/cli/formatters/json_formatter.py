"""Baseline JSON formatter -- always available, no external deps."""

from __future__ import annotations

import json
from dataclasses import asdict

from app.cli.fingerprint import fingerprint_for
from app.cli.formatters.base import OutputFormatter
from app.cli.models import CLIScanResult
from app.core.redaction import redact

# Bump if CLIScanResult's or ModuleResult's/FindingCandidate's shape
# changes in a way that would break something parsing this output
# (e.g. a CI pipeline). Anyone consuming this JSON should check this
# field rather than assume the shape is stable across versions.
# v2: each finding dict gained a "fingerprint" key (round 2, Prompt 1 --
# see app/cli/fingerprint.py) -- a stable identity string for "the same
# finding" across two scans, used by app.cli.suppression and
# app.cli.commands.compare_core.
# v3: each module dict gained a "raw_data" key (round 3, Prompt 1) --
# the module's full, untruncated raw evidence (open ports and their
# per-port verification attempts, detected services, captured headers,
# etc.), previously computed by every scanner but never surfaced by
# any formatter. JSON is deliberately the one format that gets this
# UNTRUNCATED (see html/markdown/sarif/junit formatters' own comments
# for why they truncate large raw_data payloads and this one doesn't):
# JSON is this CLI's machine-consumption format, and truncating the
# one format built for exhaustive detail would defeat the point of
# exposing raw_data at all.
# v4: top-level overall_risk_score and finding corroboration provenance.
# v5: completion state, typed module failure details, and score provenance.
SCHEMA_VERSION = 5


class JSONFormatter(OutputFormatter):
    name = "json"

    def render(self, result: CLIScanResult) -> str:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "target_value": result.target_value,
            "target_type": result.target_type,
            "resolved_ip": result.resolved_ip,
            "started_at": result.started_at.isoformat(),
            "finished_at": result.finished_at.isoformat(),
            "highest_severity": result.highest_severity,
            "overall_risk_score": result.overall_risk_score,
            "risk_score_provenance": result.risk_score_provenance,
            "completion_status": result.completion_status,
            "failed_module_count": len(result.failed_modules),
            "failed_modules": [
                {"module_name": m.module_name, "error_kind": m.error_kind,
                 "retryable": m.retryable, "error_message": m.error_message}
                for m in result.failed_modules
            ],
            "modules": [
                {
                    "module_name": m.module_name,
                    "status": str(m.status),
                    "summary": m.summary,
                    "error_message": m.error_message,
                    "error_kind": m.error_kind,
                    "retryable": m.retryable,
                    "raw_data": m.raw_data,
                    "findings": [
                        {**asdict(f), "fingerprint": fingerprint_for(m.module_name, f)}
                        for f in m.findings
                    ],
                }
                for m in result.module_results
            ],
        }
        return json.dumps(redact(payload), indent=2, default=str)
