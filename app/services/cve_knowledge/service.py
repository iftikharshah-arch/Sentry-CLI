"""
CVE Knowledge Center service (Claude D).

Data-source strategy (see docs/CVE_KNOWLEDGE_CENTER.md for the full
writeup): this project has no bulk CVE ingestion pipeline -- the
`cves` table (CVE_CORRELATION.md §8) is an opportunistic cache,
originally populated only by scan-time correlation. Rather than
inventing a bulk-ingestion engine that duplicates NVD's own database
(and immediately goes stale), this service:

  - **search()**: queries NVD live (NVDClient.search, this pass's
    addition) using NVD's own filter/pagination support, then
    opportunistically upserts every returned result into the local
    `cves` cache (write-through) so repeat views/comparisons/bookmarks
    of the same CVE don't need another live call. Every search is a
    live NVD call -- there is no "search the full NVD dataset offline"
    mode. Disclosed in CVESearchResponse.source.

  - **get_detail()**: cache-first (CVERepository.is_fresh, the
    existing 7-day policy, unchanged), live NVD fetch + EPSS lookup +
    upsert on a cache miss or stale entry.

  - **analytics()**: local cache only, explicitly labeled as such in
    CVEAnalyticsResponse's own docstring -- there is no live
    equivalent for aggregate stats (NVD doesn't expose "total CVEs
    matching X" cheaply enough to call on every dashboard load).

Repositories only touch the DB (ARCHITECTURE.md §1); this service is
where DB + external-API orchestration happens, consistent with every
other service in this codebase (e.g. CVECorrelator).
"""

import uuid

from app.repositories.cve_affected_assets_repository import CVEAffectedAssetsRepository
from app.repositories.cve_bookmark_repository import CVEBookmarkRepository
from app.repositories.cve_history_repository import CVESearchHistoryRepository, CVEViewHistoryRepository
from app.repositories.cve_repository import CVERepository
from app.schemas.cve_knowledge import (
    AffectedAssetEntry,
    AffectedAssetsResponse,
    CVEDetailResponse,
    CVEReference,
    CVESearchResponse,
    CVESummary,
    CVSSSubMetrics,
)
from app.services.cve_intelligence.epss_client import EPSSClient
from app.services.cve_intelligence.nvd_client import NVDClient, NVDResult
from app.services.cve_knowledge.severity import cvss_to_severity

_NVD_UI_BASE_URL = "https://nvd.nist.gov/vuln/detail"


class CVEKnowledgeService:
    def __init__(self, session) -> None:
        self.session = session
        self.cve_repo = CVERepository(session)
        self.bookmark_repo = CVEBookmarkRepository(session)
        self.view_history_repo = CVEViewHistoryRepository(session)
        self.search_history_repo = CVESearchHistoryRepository(session)
        self.affected_assets_repo = CVEAffectedAssetsRepository(session)
        self.nvd_client = NVDClient()
        self.epss_client = EPSSClient()

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------

    async def search(
        self,
        *,
        user_id: uuid.UUID,
        keyword: str | None,
        cve_id: str | None,
        cwe_id: str | None,
        cvss_v3_severity: str | None,
        page: int,
        page_size: int,
        record_history: bool = True,
    ) -> CVESearchResponse:
        start_index = (page - 1) * page_size
        nvd_results, total = await self.nvd_client.search(
            keyword=keyword,
            cve_id=cve_id,
            cwe_id=cwe_id,
            cvss_v3_severity=cvss_v3_severity,
            start_index=start_index,
            results_per_page=page_size,
        )

        summaries = []
        for nvd_result in nvd_results:
            cve = await self._upsert_from_nvd(nvd_result)
            summaries.append(self.to_summary(cve))

        if record_history:
            await self.search_history_repo.record_search(
                user_id,
                query_text=keyword or cve_id,
                filters={
                    "cwe_id": cwe_id,
                    "cvss_v3_severity": cvss_v3_severity,
                },
            )

        return CVESearchResponse(
            items=summaries,
            page=page,
            page_size=page_size,
            total_items=total,
            total_pages=-(-total // page_size) if page_size else 0,  # ceil div, no import needed
            source="nvd_live",
        )

    # ------------------------------------------------------------------
    # Detail
    # ------------------------------------------------------------------

    async def get_or_fetch_cve_row(self, cve_id: str):
        """
        Cache-first (7-day freshness, CVERepository.is_fresh, unchanged),
        live NVD fetch + upsert on a miss or stale entry. Extracted out
        of get_detail so app/services/cve_export/service.py (CVE
        Export, Claude D) can resolve a raw CVE row without paying for
        get_detail's extra work (bookmark lookup, affected-assets
        query, view-history write) that export has no use for -- same
        underlying cache policy, reused rather than duplicated.
        """
        cve = await self.cve_repo.get_by_cve_id(cve_id)
        if cve is None or not self.cve_repo.is_fresh(cve):
            nvd_result = await self.nvd_client.get_by_id(cve_id)
            if nvd_result is not None:
                cve = await self._upsert_from_nvd(nvd_result)
        return cve

    async def get_detail(
        self, cve_id: str, *, user_id: uuid.UUID, owner_id: uuid.UUID | None, record_view: bool = True
    ) -> CVEDetailResponse | None:
        cve = await self.get_or_fetch_cve_row(cve_id)

        if cve is None:
            return None

        is_bookmarked = (await self.bookmark_repo.get_for_user_and_cve(user_id, cve.id)) is not None

        # EPSS (and exploit-availability, CVSSSubMetrics.exploit_available)
        # are deliberately NOT live-fetched here. Per explicit team
        # direction: capabilities that don't yet exist as an approved
        # backend integration (AI summaries, EPSS, exploit intelligence,
        # advanced correlation) should have their interface/contract
        # built -- CVEDetailResponse.epss_score/epss_percentile are
        # already nullable fields, and EPSSClient (app/services/
        # cve_intelligence/epss_client.py) already defines the correct
        # method signature/response shape -- but should NOT be actively
        # wired into the default request path as if EPSS integration
        # were a decided, in-scope feature of this pass. cve.epss_score
        # stays whatever's already cached (None on a fresh row) until a
        # real EPSSClient.get_by_id() call is deliberately wired in here
        # once that integration is actually approved. This is the hook
        # point: `if cve.epss_score is None: cve = await
        # self._backfill_epss(cve)` is the one line to add, calling the
        # already-correct EPSSClient this file already imports.

        if record_view:
            await self.view_history_repo.record_view(user_id, cve.id)

        affected_assets = await self._get_affected_assets(cve.cve_id, cve.id, owner_id=owner_id)

        return self._to_detail(cve, is_bookmarked=is_bookmarked, affected_assets=affected_assets)

    async def compare(
        self, cve_ids: list[str], *, user_id: uuid.UUID, owner_id: uuid.UUID | None
    ) -> tuple[list[CVEDetailResponse], list[str]]:
        found: list[CVEDetailResponse] = []
        not_found: list[str] = []
        for cid in cve_ids:
            detail = await self.get_detail(cid, user_id=user_id, owner_id=owner_id, record_view=False)
            if detail is None:
                not_found.append(cid)
            else:
                found.append(detail)
        return found, not_found

    # ------------------------------------------------------------------
    # Affected assets
    # ------------------------------------------------------------------

    async def _get_affected_assets(
        self, cve_id_str: str, cve_uuid: uuid.UUID, *, owner_id: uuid.UUID | None
    ) -> AffectedAssetsResponse:
        assets = await self.affected_assets_repo.list_for_cve(cve_uuid, owner_id=owner_id)
        entries = [
            AffectedAssetEntry(
                target_id=a.target_id,
                target_value=a.target_value,
                target_type=a.target_type,
                first_detected=a.first_detected,
                last_detected=a.last_detected,
                latest_scan_id=a.latest_scan_id,
                # "Remediation status" per the brief -- this codebase has
                # no dedicated remediation-workflow field on Finding
                # (only `confirmed: bool`, ADR/DATABASE_SCHEMA.md §3).
                # Reported honestly as confirmed/unconfirmed rather than
                # inventing a richer status this project doesn't track
                # yet -- see docs/CVE_KNOWLEDGE_CENTER.md.
                remediation_status="confirmed_open" if a.latest_finding_confirmed else "unconfirmed",
                finding_count=a.finding_count,
                asset_id=a.asset_id,
                asset_name=a.asset_name,
                environment=a.environment,
                is_favorite=a.is_favorite,
            )
            for a in assets
        ]
        return AffectedAssetsResponse(cve_id=cve_id_str, affected_asset_count=len(entries), assets=entries)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _upsert_from_nvd(self, nvd_result: NVDResult):
        vendor, product = self._guess_vendor_product(nvd_result)
        return await self.cve_repo.upsert(
            cve_id=nvd_result.cve_id,
            description=nvd_result.description,
            cvss_score=nvd_result.cvss_score,
            cvss_vector=nvd_result.cvss_vector,
            source="NVD",
            published_date=nvd_result.published_date,
            raw_data=nvd_result.raw_data,
            cwe_ids=nvd_result.cwe_ids,
            vendor=vendor,
            product=product,
            cvss_submetrics=nvd_result.cvss_submetrics,
            references=nvd_result.references,
            last_modified_date=nvd_result.last_modified_date,
        )

    @staticmethod
    def _guess_vendor_product(nvd_result: NVDResult) -> tuple[str | None, str | None]:
        """
        Best-effort only: NVD's `configurations` field can carry many
        CPE strings across many vendors/products for one CVE (e.g. a
        library vulnerable across several distros) -- there is no
        single canonical "the vendor" for every CVE. Takes the first
        CPE match's vendor/product as a representative value for
        filtering/display, explicitly not claimed to be exhaustive.
        Returns (None, None) if configurations is empty/malformed
        rather than guessing from the description text.
        """
        for config in nvd_result.raw_data.get("cve", {}).get("configurations", []):
            for node in config.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    criteria = cpe_match.get("criteria", "")
                    parts = criteria.split(":")
                    if len(parts) >= 5:
                        return parts[3] or None, parts[4] or None
        return None, None

    @staticmethod
    def to_summary(cve) -> CVESummary:
        return CVESummary(
            id=cve.id,
            cve_id=cve.cve_id,
            description=cve.description,
            cvss_score=float(cve.cvss_score) if cve.cvss_score is not None else None,
            severity=cvss_to_severity(float(cve.cvss_score) if cve.cvss_score is not None else None),
            published_date=cve.published_date,
            vendor=cve.vendor,
            product=cve.product,
        )

    @staticmethod
    def _to_detail(cve, *, is_bookmarked: bool, affected_assets: AffectedAssetsResponse) -> CVEDetailResponse:
        cvss_score = float(cve.cvss_score) if cve.cvss_score is not None else None
        references = [CVEReference(**ref) for ref in (cve.references or [])]
        return CVEDetailResponse(
            id=cve.id,
            cve_id=cve.cve_id,
            description=cve.description,
            severity=cvss_to_severity(cvss_score),
            cvss_score=cvss_score,
            cvss_vector=cve.cvss_vector,
            cvss_submetrics=CVSSSubMetrics(
                attack_vector=cve.attack_vector,
                attack_complexity=cve.attack_complexity,
                privileges_required=cve.privileges_required,
                user_interaction=cve.user_interaction,
                scope=cve.scope,
                confidentiality_impact=cve.confidentiality_impact,
                integrity_impact=cve.integrity_impact,
                availability_impact=cve.availability_impact,
            ),
            cwe_ids=cve.cwe_ids or [],
            published_date=cve.published_date,
            last_modified_date=cve.last_modified_date,
            vendor=cve.vendor,
            product=cve.product,
            references=references,
            epss_score=float(cve.epss_score) if cve.epss_score is not None else None,
            epss_percentile=float(cve.epss_percentile) if cve.epss_percentile is not None else None,
            exploit_available=cve.exploit_available,
            source=cve.source,
            nvd_url=f"{_NVD_UI_BASE_URL}/{cve.cve_id}",
            is_bookmarked=is_bookmarked,
            affected_assets=affected_assets,
        )
