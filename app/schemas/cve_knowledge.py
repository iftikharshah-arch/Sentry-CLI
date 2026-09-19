"""CVE Knowledge Center schemas (Claude D)."""

import uuid
from datetime import date, datetime

from pydantic import BaseModel


class CVSSSubMetrics(BaseModel):
    attack_vector: str | None = None
    attack_complexity: str | None = None
    privileges_required: str | None = None
    user_interaction: str | None = None
    scope: str | None = None
    confidentiality_impact: str | None = None
    integrity_impact: str | None = None
    availability_impact: str | None = None


class CVEReference(BaseModel):
    url: str | None = None
    source: str | None = None
    tags: list[str] = []


class CVESummary(BaseModel):
    """List/search-result row -- lighter than CVEDetailResponse."""

    id: uuid.UUID
    cve_id: str
    description: str
    cvss_score: float | None
    severity: str
    published_date: date | None
    vendor: str | None
    product: str | None


class CVESearchResponse(BaseModel):
    """
    Shape matches `PaginatedEnvelope<T>` (frontend `types/common.ts`) /
    `PaginatedResponse` (`app/schemas/common.py`) exactly -- items/
    page/page_size/total_items/total_pages, not a bespoke results/total
    shape. Corrected after reading the real frontend convention
    directly (frontend-handoff/frontend/src/types/common.ts) rather
    than inventing a response shape independently -- see
    docs/CVE_KNOWLEDGE_CENTER.md's changelog for this fix.
    """

    items: list[CVESummary]
    page: int
    page_size: int
    total_items: int
    total_pages: int
    source: str  # "nvd_live" | "local_cache" -- see service docstring


class AffectedAssetEntry(BaseModel):
    target_id: uuid.UUID
    target_value: str
    target_type: str
    first_detected: datetime
    last_detected: datetime
    latest_scan_id: uuid.UUID
    remediation_status: str  # "confirmed_open" | "unconfirmed" -- see service docstring
    finding_count: int
    # Asset Management (Claude B) reconciliation -- all None when this
    # Target has never been added as a formal Asset (a normal case, not
    # missing data). See CVEAffectedAssetsRepository's module docstring
    # for why this stays a LEFT JOIN enrichment rather than a required
    # field or an ownership-scoping change.
    asset_id: uuid.UUID | None = None
    asset_name: str | None = None
    environment: str | None = None
    is_favorite: bool | None = None


class AffectedAssetsResponse(BaseModel):
    cve_id: str
    affected_asset_count: int
    assets: list[AffectedAssetEntry]


class CVEDetailResponse(BaseModel):
    id: uuid.UUID
    cve_id: str
    description: str
    severity: str
    cvss_score: float | None
    cvss_vector: str | None
    cvss_submetrics: CVSSSubMetrics
    cwe_ids: list[str]
    published_date: date | None
    last_modified_date: date | None
    vendor: str | None
    product: str | None
    references: list[CVEReference]
    epss_score: float | None
    epss_percentile: float | None
    exploit_available: bool | None
    source: str
    nvd_url: str
    is_bookmarked: bool
    affected_assets: AffectedAssetsResponse


class CVEComparisonRequest(BaseModel):
    cve_ids: list[str]  # max enforced in the route, not here -- see API_CONTRACTS-style validation note in the router


class CVEExportRequest(BaseModel):
    cve_ids: list[str]  # 1..MAX_EXPORT_CVES (app/services/cve_export/service.py) -- enforced in the route
    format: str  # "pdf" | "html" | "json" | "csv" -- enforced via Query pattern in the route, mirrors format params elsewhere (e.g. reports.py)


class CVEComparisonResponse(BaseModel):
    cves: list[CVEDetailResponse]
    not_found: list[str]


class BookmarkResponse(BaseModel):
    id: uuid.UUID
    cve: CVESummary
    created_at: datetime


class BookmarkListResponse(BaseModel):
    items: list[BookmarkResponse]
    page: int
    page_size: int
    total_items: int
    total_pages: int


class RecentlyViewedResponse(BaseModel):
    results: list[CVESummary]


class MostViewedEntry(BaseModel):
    cve: CVESummary
    view_count: int


class MostViewedResponse(BaseModel):
    results: list[MostViewedEntry]


class RecentSearchEntry(BaseModel):
    id: uuid.UUID
    query_text: str | None
    filters: dict | None
    created_at: datetime


class RecentSearchesResponse(BaseModel):
    results: list[RecentSearchEntry]


class CVEAnalyticsResponse(BaseModel):
    """
    Reflects only CVEs currently cached by this deployment (via prior
    scans or prior Knowledge Center searches/views) -- NOT a full NVD
    census. See docs/CVE_KNOWLEDGE_CENTER.md "Known Limitations."
    `total_cached` is the honest denominator every other count here is
    a fraction of; deliberately surfaced in the response, not hidden,
    so a frontend can (and should) label this "CVEs known to this
    deployment" rather than implying it's NVD's global total.
    """

    total_cached: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    recently_published: list[CVESummary]
    recently_updated: list[CVESummary]
