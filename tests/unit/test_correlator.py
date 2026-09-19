"""
Tests for app/services/cve_intelligence/correlator.py's decision logic,
using mocked NVD/CIRCL clients (no real network calls) against a real
Postgres-backed session (db_session fixture) for the write-through
cache path. Confirmed running and passing as part of the full suite.
"""

from datetime import date
from unittest.mock import AsyncMock

import pytest

from app.services.cve_intelligence.correlator import CVECorrelator
from app.services.cve_intelligence.nvd_client import NVDResult
from app.services.cve_intelligence.version_matching import VersionRange


@pytest.fixture
def correlator(db_session):
    c = CVECorrelator(db_session)
    c.nvd_client = AsyncMock()
    c.circl_client = AsyncMock()
    return c


class TestCorrelatorPathSelection:
    @pytest.mark.asyncio
    async def test_path_a_success_skips_path_b_and_c(self, correlator):
        correlator.nvd_client.search_by_cpe.return_value = [
            NVDResult(
                cve_id="CVE-2023-1111", description="desc", cvss_score=7.5, cvss_vector=None,
                published_date=date(2023, 1, 1), raw_data={},
                version_range=VersionRange(end_excluding="1.19.0"),
            )
        ]

        matches = await correlator.correlate([{"name": "nginx", "version": "1.18.0"}])

        assert len(matches) == 1
        assert matches[0].confidence == "HIGH"
        assert matches[0].reportable is True
        assert matches[0].match_basis == "cpe_affected_version_range_confirmed"
        correlator.nvd_client.search_by_keyword.assert_not_called()
        correlator.circl_client.search.assert_not_called()

    @pytest.mark.asyncio
    async def test_falls_through_to_path_b_when_path_a_empty(self, correlator):
        correlator.nvd_client.search_by_cpe.return_value = []
        correlator.nvd_client.search_by_keyword.return_value = [
            NVDResult(
                cve_id="CVE-2023-2222", description="desc", cvss_score=5.0, cvss_vector=None,
                published_date=None, raw_data={}, version_range=None,
            )
        ]

        matches = await correlator.correlate([{"name": "nginx", "version": "1.18.0"}])

        assert len(matches) == 1
        assert matches[0].confidence == "LOW"  # Path B is always LOW per section 5
        assert matches[0].reportable is False
        assert matches[0].match_basis == "nvd_keyword_candidate"

    @pytest.mark.asyncio
    async def test_falls_through_to_path_c_when_nvd_exhausted(self, correlator):
        correlator.nvd_client.search_by_cpe.return_value = []
        correlator.nvd_client.search_by_keyword.return_value = []
        from app.services.cve_intelligence.circl_client import CIRCLResult

        correlator.circl_client.search.return_value = [
            CIRCLResult(cve_id="CVE-2023-3333", description="desc", cvss_score=6.0, published_date=None, raw_data={})
        ]

        matches = await correlator.correlate([{"name": "nginx", "version": "1.18.0"}])

        assert len(matches) == 1
        assert matches[0].source == "CIRCL"
        assert matches[0].confidence == "LOW"
        assert matches[0].reportable is False
        assert matches[0].match_basis == "circl_product_only_candidate"

    @pytest.mark.asyncio
    async def test_no_match_anywhere_produces_no_finding(self, correlator):
        correlator.nvd_client.search_by_cpe.return_value = []
        correlator.nvd_client.search_by_keyword.return_value = []
        correlator.circl_client.search.return_value = []

        matches = await correlator.correlate([{"name": "nginx", "version": "1.18.0"}])

        assert matches == []  # never fabricate a CVE, per PROJECT_SPECIFICATION.md section 8

    @pytest.mark.asyncio
    async def test_technology_with_no_cpe_mapping_skips_straight_to_path_b(self, correlator):
        correlator.nvd_client.search_by_keyword.return_value = []
        correlator.circl_client.search.return_value = []

        await correlator.correlate([{"name": "some-unmapped-obscure-tool", "version": "2.0"}])

        correlator.nvd_client.search_by_cpe.assert_not_called()
        correlator.nvd_client.search_by_keyword.assert_called_once()

    @pytest.mark.asyncio
    async def test_missing_version_skips_correlation_entirely(self, correlator):
        matches = await correlator.correlate([{"name": "nginx", "version": None}])

        assert matches == []
        correlator.nvd_client.search_by_cpe.assert_not_called()


class TestCorrelatorDuplicateHandling:
    @pytest.mark.asyncio
    async def test_same_name_and_version_reported_twice_correlates_once(self, correlator):
        """
        technology_scanner can legitimately report the same (name,
        version) pair twice from two different detection signals under
        different categories (e.g. both the Server header and a
        misconfigured X-Powered-By header naming the same software).
        Without deduping, this would run correlation twice and create
        duplicate Finding rows for the exact same CVE.
        """
        correlator.nvd_client.search_by_cpe.return_value = [
            NVDResult(
                cve_id="CVE-2023-1111", description="desc", cvss_score=7.5, cvss_vector=None,
                published_date=date(2023, 1, 1), raw_data={},
                version_range=VersionRange(end_excluding="1.19.0"),
            )
        ]

        matches = await correlator.correlate(
            [
                {"name": "nginx", "version": "1.18.0", "category": "web_server"},
                {"name": "nginx", "version": "1.18.0", "category": "backend_framework"},
            ]
        )

        assert len(matches) == 1
        assert correlator.nvd_client.search_by_cpe.call_count == 1

    @pytest.mark.asyncio
    async def test_out_of_range_cpe_result_is_candidate_not_finding(self, correlator):
        correlator.nvd_client.search_by_cpe.return_value = [
            NVDResult(
                cve_id="CVE-2023-9999", description="desc", cvss_score=9.8, cvss_vector=None,
                published_date=None, raw_data={},
                version_range=VersionRange(end_excluding="1.19.0"),
            )
        ]

        matches = await correlator.correlate([{"name": "nginx", "version": "1.20.0"}])

        assert len(matches) == 1
        assert matches[0].confidence == "LOW"
        assert matches[0].reportable is False
        assert matches[0].match_basis == "cpe_version_out_of_range"

    @pytest.mark.asyncio
    async def test_cpe_without_version_range_is_not_reportable(self, correlator):
        correlator.nvd_client.search_by_cpe.return_value = [
            NVDResult(cve_id="CVE-2023-8888", description="desc", cvss_score=8.0, cvss_vector=None,
                      published_date=None, raw_data={}, version_range=None)
        ]
        matches = await correlator.correlate([{"name": "nginx", "version": "1.18.0"}])
        assert matches[0].reportable is False
        assert matches[0].match_basis == "cpe_product_match_without_affected_version_range"

    @pytest.mark.asyncio
    async def test_same_name_different_version_correlates_separately(self, correlator):
        """Different versions of the same-named technology are NOT duplicates."""
        correlator.nvd_client.search_by_cpe.return_value = [
            NVDResult(
                cve_id="CVE-2023-1111", description="desc", cvss_score=7.5, cvss_vector=None,
                published_date=date(2023, 1, 1), raw_data={}, version_range=None,
            )
        ]

        await correlator.correlate(
            [
                {"name": "nginx", "version": "1.18.0"},
                {"name": "nginx", "version": "1.20.0"},
            ]
        )

        assert correlator.nvd_client.search_by_cpe.call_count == 2
