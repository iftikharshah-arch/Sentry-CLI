"""
CVE Knowledge Center routes (Claude D).

Open to any authenticated user (get_current_user, no permission gate)
-- this is a reference/research tool, not scan/report data; the brief
frames it explicitly as usable "even without running a scan." The one
place ownership scoping still applies is Affected Assets (§ below),
which reveals which of *this deployment's* scans found a given CVE --
that's scan data, so it follows the same VIEW_ALL_SCANS-or-own-scans
rule as GET /scans and the dashboard (see app/api/v1/dashboard.py's
identical pattern).
"""

import uuid

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppException
from app.db.session import get_db_session
from app.models.cve import CVEBookmark
from app.models.user import User
from app.repositories.cve_bookmark_repository import CVEBookmarkRepository
from app.repositories.cve_history_repository import CVESearchHistoryRepository, CVEViewHistoryRepository
from app.repositories.cve_repository import CVERepository
from app.schemas.cve_knowledge import (
    BookmarkListResponse,
    BookmarkResponse,
    CVEAnalyticsResponse,
    CVEComparisonRequest,
    CVEComparisonResponse,
    CVEDetailResponse,
    CVEExportRequest,
    CVESearchResponse,
    MostViewedEntry,
    MostViewedResponse,
    RecentlyViewedResponse,
    RecentSearchEntry,
    RecentSearchesResponse,
)
from app.security.dependencies import get_current_user
from app.services.cve_export.service import MAX_EXPORT_CVES, CVEExportService
from app.security.roles import Permission, role_has_permission
from app.services.cve_knowledge.service import CVEKnowledgeService

router = APIRouter(prefix="/cve-knowledge", tags=["cve-knowledge"])

_MAX_COMPARISON_CVES = 5


def _owner_scope(user: User) -> uuid.UUID | None:
    """
    RESOLVED (Claude A): stays VIEW_ALL_SCANS, no dedicated Knowledge
    Center permission added.

    This was flagged as an open design question -- does Knowledge
    Center visibility deserve its own permission instead of reusing
    VIEW_ALL_SCANS? On inspection, this helper doesn't actually gate
    "Knowledge Center visibility": every call site (get_cve_detail,
    compare_cves) uses it only to scope the Affected Assets sub-section
    of the response (see CVEKnowledgeService.get_detail's
    `_get_affected_assets` call) -- i.e. which of *this deployment's
    scans* found the CVE. That's scan data surfaced inside a Knowledge
    Center response, not Knowledge Center data itself. The module
    docstring above already says as much for the feature as a whole;
    this function is that same rule, not a separate stand-in for it.
    A dedicated `Permission.VIEW_ALL_CVE_KNOWLEDGE` would be a
    same-behavior rename, not a behavior change -- the actual CVE
    content (search/detail/compare/bookmarks/history) has no permission
    gate at all by design and isn't touched by this helper either way.
    Kept the name `_owner_scope` (not renamed to something
    scans-specific) since every call site already reads through this
    one helper -- if a genuinely Knowledge-Center-scoped permission
    need ever surfaces (e.g. gating bookmarks/history themselves,
    which currently have none), swapping this one function is still
    the single change point.
    """
    return None if role_has_permission(user.role, Permission.VIEW_ALL_SCANS) else user.id


@router.get(
    "/search",
    response_model=CVESearchResponse,
    summary="Search CVEs",
    description=(
        "Live query against NVD (this deployment has no bulk CVE ingestion pipeline -- "
        "see docs/CVE_KNOWLEDGE_CENTER.md). Results are cached locally as a side effect "
        "so repeat detail/bookmark/compare calls for the same CVE don't re-fetch."
    ),
)
async def search_cves(
    keyword: str | None = Query(None, max_length=256),
    cve_id: str | None = Query(None, pattern=r"^CVE-\d{4}-\d{4,}$"),
    cwe_id: str | None = Query(None, pattern=r"^CWE-\d+$"),
    cvss_v3_severity: str | None = Query(None, pattern="^(?i)(low|medium|high|critical)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> CVESearchResponse:
    service = CVEKnowledgeService(session)
    return await service.search(
        user_id=user.id,
        keyword=keyword,
        cve_id=cve_id,
        cwe_id=cwe_id,
        cvss_v3_severity=cvss_v3_severity,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{cve_id}",
    response_model=CVEDetailResponse,
    responses={404: {"description": "CVE not found in the local cache or on NVD."}},
    summary="CVE detail",
)
async def get_cve_detail(
    cve_id: str,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> CVEDetailResponse:
    service = CVEKnowledgeService(session)
    detail = await service.get_detail(cve_id, user_id=user.id, owner_id=_owner_scope(user))
    if detail is None:
        raise NotFoundError(f"CVE {cve_id} was not found.")
    return detail


@router.post(
    "/compare",
    response_model=CVEComparisonResponse,
    summary="Compare up to 5 CVEs",
)
async def compare_cves(
    body: CVEComparisonRequest,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> CVEComparisonResponse:
    if not body.cve_ids or len(body.cve_ids) > _MAX_COMPARISON_CVES:
        raise ValidationAppException(
            f"Provide between 1 and {_MAX_COMPARISON_CVES} CVE IDs.",
            details=[{"field": "cve_ids", "issue": f"got {len(body.cve_ids)}"}],
        )
    service = CVEKnowledgeService(session)
    found, not_found = await service.compare(body.cve_ids, user_id=user.id, owner_id=_owner_scope(user))
    return CVEComparisonResponse(cves=found, not_found=not_found)


@router.post(
    "/export",
    summary="Export one or more CVEs as PDF, HTML, JSON, or CSV",
    description=(
        f"Covers single-CVE, multi-CVE, search-result, and bookmark exports uniformly -- "
        f"the caller supplies whatever list of CVE IDs is relevant to their context (a "
        f"single detail page, a comparison selection, a page of search results, or a "
        f"bookmarks list); this endpoint doesn't distinguish between those cases, since "
        f"the export itself is identical either way. Capped at {MAX_EXPORT_CVES} CVE IDs "
        f"per request -- excess IDs are silently truncated, not rejected (see "
        f"`truncated` in the json export / the truncation notice in pdf/html)."
    ),
    responses={
        422: {"description": "Empty cve_ids list, or unsupported format."},
        501: {
            "description": (
                "format=pdf requested but WeasyPrint (or its system dependencies) "
                "isn't installed in this environment."
            )
        },
    },
)
async def export_cves(
    body: CVEExportRequest,
    format: str = Query(..., pattern="^(pdf|html|json|csv)$"),
    _user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    if not body.cve_ids:
        raise ValidationAppException(
            "Provide at least one CVE ID.", details=[{"field": "cve_ids", "issue": "empty list"}]
        )

    service = CVEExportService(session)
    try:
        content, media_type = await service.export(body.cve_ids, format)
    except ImportError as exc:
        # WeasyPrint unavailable -- 501 Not Implemented, not 500: this
        # is a known, documented environment limitation (same one
        # report_generation/pdf_renderer.py already discloses), not an
        # application bug. A caller/frontend can distinguish "PDF
        # generation isn't supported here" from "something broke."
        return Response(content=str(exc), status_code=501, media_type="text/plain")

    filename_ids = "-".join(body.cve_ids[:3]) + ("-and-more" if len(body.cve_ids) > 3 else "")
    filename = f"cve-export-{filename_ids}.{format}"
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post(
    "/bookmarks/{cve_id}",
    response_model=BookmarkResponse,
    status_code=201,
    responses={
        404: {"description": "CVE not found."},
        409: {"description": "Already bookmarked."},
    },
    summary="Bookmark a CVE",
)
async def add_bookmark(
    cve_id: str,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> BookmarkResponse:
    cve_repo = CVERepository(session)
    cve = await cve_repo.get_by_cve_id(cve_id)
    if cve is None:
        raise NotFoundError(f"CVE {cve_id} was not found -- search or view it first so it's cached.")

    bookmark_repo = CVEBookmarkRepository(session)
    existing = await bookmark_repo.get_for_user_and_cve(user.id, cve.id)
    if existing is not None:
        raise ConflictError(f"CVE {cve_id} is already bookmarked.")

    bookmark = await bookmark_repo.add(CVEBookmark(user_id=user.id, cve_id=cve.id))
    service = CVEKnowledgeService(session)
    return BookmarkResponse(id=bookmark.id, cve=service.to_summary(cve), created_at=bookmark.created_at)


@router.delete(
    "/bookmarks/{cve_id}",
    status_code=204,
    responses={404: {"description": "CVE not found, or not bookmarked by this user."}},
    summary="Remove a bookmark",
)
async def remove_bookmark(
    cve_id: str,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    cve_repo = CVERepository(session)
    cve = await cve_repo.get_by_cve_id(cve_id)
    if cve is None:
        raise NotFoundError(f"CVE {cve_id} was not found.")

    bookmark_repo = CVEBookmarkRepository(session)
    existing = await bookmark_repo.get_for_user_and_cve(user.id, cve.id)
    if existing is None:
        raise NotFoundError(f"CVE {cve_id} is not bookmarked by this user.")
    await bookmark_repo.delete(existing)


@router.get(
    "/bookmarks/",
    response_model=BookmarkListResponse,
    summary="List bookmarks",
)
async def list_bookmarks(
    keyword: str | None = Query(None, max_length=256),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> BookmarkListResponse:
    bookmark_repo = CVEBookmarkRepository(session)
    bookmarks, total = await bookmark_repo.list_for_user_paginated(
        user.id, page=page, page_size=page_size, keyword=keyword
    )
    service = CVEKnowledgeService(session)
    results = [
        BookmarkResponse(id=b.id, cve=service.to_summary(b.cve), created_at=b.created_at) for b in bookmarks
    ]
    total_pages = -(-total // page_size) if page_size else 0
    return BookmarkListResponse(items=results, page=page, page_size=page_size, total_items=total, total_pages=total_pages)


@router.get(
    "/history/recent",
    response_model=RecentlyViewedResponse,
    summary="Recently viewed CVEs",
)
async def recently_viewed(
    limit: int = Query(20, ge=1, le=100),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> RecentlyViewedResponse:
    view_history_repo = CVEViewHistoryRepository(session)
    cves = await view_history_repo.list_recent_for_user(user.id, limit=limit)
    service = CVEKnowledgeService(session)
    return RecentlyViewedResponse(results=[service.to_summary(c) for c in cves])


@router.get(
    "/history/most-viewed",
    response_model=MostViewedResponse,
    summary="Most frequently viewed CVEs",
)
async def most_viewed(
    limit: int = Query(10, ge=1, le=50),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> MostViewedResponse:
    view_history_repo = CVEViewHistoryRepository(session)
    rows = await view_history_repo.most_frequently_viewed_for_user(user.id, limit=limit)
    service = CVEKnowledgeService(session)
    return MostViewedResponse(
        results=[MostViewedEntry(cve=service.to_summary(cve), view_count=count) for cve, count in rows]
    )


@router.get(
    "/history/searches",
    response_model=RecentSearchesResponse,
    summary="Recent searches",
)
async def recent_searches(
    limit: int = Query(20, ge=1, le=100),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> RecentSearchesResponse:
    search_history_repo = CVESearchHistoryRepository(session)
    rows = await search_history_repo.list_recent_for_user(user.id, limit=limit)
    return RecentSearchesResponse(
        results=[
            RecentSearchEntry(id=r.id, query_text=r.query_text, filters=r.filters, created_at=r.created_at)
            for r in rows
        ]
    )


@router.get(
    "/analytics/dashboard",
    response_model=CVEAnalyticsResponse,
    summary="CVE Knowledge Center analytics",
    description=(
        "Reflects only CVEs currently cached by this deployment (from prior scans or "
        "prior Knowledge Center searches/views), not a full NVD census -- see "
        "`total_cached` and docs/CVE_KNOWLEDGE_CENTER.md."
    ),
)
async def cve_analytics(
    session: AsyncSession = Depends(get_db_session),
    _user: User = Depends(get_current_user),
) -> CVEAnalyticsResponse:
    cve_repo = CVERepository(session)
    counts = await cve_repo.analytics_counts()
    recent_pub = await cve_repo.list_recently_published()
    recent_upd = await cve_repo.list_recently_updated()
    service = CVEKnowledgeService(session)
    return CVEAnalyticsResponse(
        **counts,
        recently_published=[service.to_summary(c) for c in recent_pub],
        recently_updated=[service.to_summary(c) for c in recent_upd],
    )
