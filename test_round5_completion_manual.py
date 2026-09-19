"""Focused offline checks for the final Round 5 integration seams."""

from __future__ import annotations

import asyncio

from app.cli.auth import resolve_auth
from app.engine.endpoint_inventory import crawler_paths, preferred_query_endpoint, query_probe_url
from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext
from app.services.risk_scoring.calculator import score_findings


context = ScanContext("example.test", "domain", "192.0.2.1")
context.prior_results["crawler_scanner"] = ModuleResult(
    "crawler_scanner", ModuleStatus.SUCCESS,
    raw_data={"endpoints": [{"url": "https://example.test/users?id=1&view=full", "method": "GET",
                              "parameters": ["id", "view"], "depth": 1}]},
)
endpoint = preferred_query_endpoint(context, "id", "https://example.test")
assert endpoint.endswith("/users?id=1&view=full")
assert query_probe_url(endpoint, "id", "1'").endswith("/users?view=full&id=1%27")
assert crawler_paths(context, 2) == ["users"]

base = {
    "id": "one", "title": "Confirmed issue", "category": "test", "severity": "high",
    "module_name": "sqli_scanner", "cvss_score": 7.0, "cve_cvss_scores": [],
    "cve_confidences": [], "confidence": "high", "verification_status": "confirmed",
    "finding_type": "vulnerability", "root_cause_key": "root:test", "corroborated_by": [],
}
unsupported = score_findings([base])[0]
supported = score_findings([{**base, "corroborated_by": [{"module_name": "service_scanner"}]}])[0]
assert supported.corroboration_factor == 1.05
assert supported.weighted_score > unsupported.weighted_score

session = asyncio.run(resolve_auth({"auth": {"mode": "basic", "username": "user", "password": "pass"}}))
assert session.headers["Authorization"].startswith("Basic ")
assert session.cookies == {}

print("6/6 final integration assertions passed")
