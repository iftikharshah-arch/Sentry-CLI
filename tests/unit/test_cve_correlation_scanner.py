from datetime import date
from types import SimpleNamespace

import pytest

from app.engine.scanners.base import ModuleResult, ModuleStatus, ScanContext
from app.engine.scanners.cve_correlation_scanner import CVECorrelationScanner, MAX_FINDINGS_PER_COMPONENT


class FakeCorrelator:
    async def correlate(self, technologies, source_module="technology_scanner"):
        product = technologies[0]["name"]
        version = technologies[0]["version"]
        return [
            SimpleNamespace(
                cve_id=f"CVE-2026-{index:04d}", description=f"Fixture CVE {index}",
                cvss_score=float(index), published_date=date(2026, 1, index), source="NVD",
                confidence="HIGH", technology_name=product, technology_version=version,
                reportable=True, match_basis="cpe_exact_version_confirmed",
            )
            for index in range(1, 8)
        ]


def _context(with_versions=True):
    prior = {}
    if with_versions:
        prior["technology_scanner"] = ModuleResult(
            module_name="technology_scanner", status=ModuleStatus.SUCCESS,
            raw_data={"technologies": [{
                "name": "ExampleServer", "version": "1.2.3", "confidence": "high", "cve_eligible": True,
            }]},
        )
    return ScanContext(target_value="example.test", target_type="domain", resolved_ip="203.0.113.10", prior_results=prior)


@pytest.mark.asyncio
async def test_maps_fields_and_caps_findings_but_retains_all_raw_matches():
    result = await CVECorrelationScanner(FakeCorrelator()).run(_context())

    assert result.status == ModuleStatus.SUCCESS
    assert len(result.findings) == MAX_FINDINGS_PER_COMPONENT == 5
    assert len(result.raw_data["matches"]) == 7
    assert sum(item["surfaced"] for item in result.raw_data["matches"]) == 5
    finding = result.findings[0]
    # Fixtures are sorted by highest CVSS first; surfaced entry 0 has CVSS 7,
    # which maps to NVD's high band only when it is actually selected. The
    # fake object's order is retained in findings, so CVE-2026-0001 is low.
    assert finding.severity == "low"
    assert finding.finding_type == "known_vulnerability"
    assert finding.confidence == "high"
    assert finding.verification_status == "confirmed_version_match"
    assert finding.detection_method == "cve_database_version_correlation"
    assert "not a verified exploit" in finding.description


@pytest.mark.asyncio
async def test_no_version_data_is_clean_noop():
    result = await CVECorrelationScanner(FakeCorrelator()).run(_context(with_versions=False))

    assert result.status == ModuleStatus.SUCCESS
    assert result.findings == []
    assert result.raw_data["matches"] == []
