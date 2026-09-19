"""Dependency-free synthetic smoke test for cve_correlation_scanner."""

import asyncio
import sys
import types
from datetime import date
from types import SimpleNamespace


correlator_stub = types.ModuleType("app.services.cve_intelligence.correlator")
correlator_stub.CVECorrelator = object
sys.modules[correlator_stub.__name__] = correlator_stub

from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext
from app.engine.scanners.cve_correlation_scanner import CVECorrelationScanner, MAX_FINDINGS_PER_COMPONENT


class FakeCorrelator:
    async def correlate(self, technologies, source_module="technology_scanner"):
        return [
            SimpleNamespace(
                cve_id=f"CVE-2026-{index:04d}",
                description=f"Fixture CVE {index}",
                cvss_score=float(index),
                published_date=date(2026, 1, index),
                source="NVD",
                confidence="HIGH",
                reportable=True,
                match_basis="cpe_exact_version_confirmed",
            )
            for index in range(1, 8)
        ]


async def main() -> None:
    technology_result = ModuleResult(
        module_name="technology_scanner",
        status=ModuleStatus.SUCCESS,
        raw_data={"technologies": [{
            "name": "ExampleServer", "version": "1.2.3", "confidence": "high", "cve_eligible": True,
        }]},
    )
    context = ScanContext(
        target_value="example.test", target_type="domain", resolved_ip="203.0.113.10",
        prior_results={"technology_scanner": technology_result},
    )
    result = await CVECorrelationScanner(FakeCorrelator()).run(context)
    assert len(result.findings) == MAX_FINDINGS_PER_COMPONENT == 5
    assert len(result.raw_data["matches"]) == 7
    assert sum(item["surfaced"] for item in result.raw_data["matches"]) == 5
    assert all(f.finding_type == "known_vulnerability" for f in result.findings)
    assert all(f.verification_status == "confirmed_version_match" for f in result.findings)

    empty = await CVECorrelationScanner(FakeCorrelator()).run(
        ScanContext(target_value="example.test", target_type="domain", resolved_ip="203.0.113.10")
    )
    assert empty.status == ModuleStatus.SUCCESS and not empty.findings and not empty.raw_data["matches"]
    print("2/2 assertions groups passed")


asyncio.run(main())
