"""
AI Intelligence routes -- Claude A ownership.

All routes are read-only GETs: they generate/return AI content derived
from existing scan/finding data, never mutate it. Access control
mirrors reports.py/scans.py's existing "own it, or hold the blanket
view permission" pattern exactly (VIEW_ALL_SCANS is reused rather than
inventing a new AI-specific permission -- ability to view a scan's
data implies ability to view AI-generated commentary on that same
data, nothing new is being exposed).
"""

import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundError
from app.core.logging import get_logger
from app.core.rate_limit import rate_limit_ai_question
from app.db.session import get_db_session
from app.models.user import User
from app.repositories.finding_repository import FindingRepository
from app.repositories.scan_repository import ScanRepository
from app.schemas.ai_intelligence import AIContentResponse, AIStatusResponse, AskQuestionRequest
from app.security.dependencies import get_current_user
from app.security.roles import Permission, role_has_permission
from app.services.ai_intelligence.provider import CompletionResult
from app.services.ai_intelligence.service import AIIntelligenceNotFoundError, AIIntelligenceService

logger = get_logger("app.api.ai_intelligence")
router = APIRouter(prefix="/ai", tags=["ai-intelligence"])


def _to_response(result: CompletionResult) -> AIContentResponse:
    return AIContentResponse(content=result.text, provider=result.provider_name, model=result.model, degraded=result.degraded)


def _ensure_can_view_scan(scan, user: User) -> None:
    """Identical rule to app/api/v1/scans.py's _ensure_can_view_scan -- see that module for the 404-not-403 rationale."""
    if scan.created_by != user.id and not role_has_permission(user.role, Permission.VIEW_ALL_SCANS):
        raise NotFoundError(f"Scan {scan.id} was not found.")


@router.get(
    "/status",
    response_model=AIStatusResponse,
    summary="Current AI provider mode (openai/local/offline) and health",
)
async def get_ai_status(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> AIStatusResponse:
    status = await AIIntelligenceService(session).provider_status()
    return AIStatusResponse(**status)


@router.post(
    "/ask",
    response_model=AIContentResponse,
    summary="AI Security Assistant: ask a free-form security question, optionally scoped to a scan",
    responses={
        404: {"description": "scan_id given but not found, or the caller cannot view it."},
        429: {"description": "Too many questions in a short window -- see AI_QUESTION_RATE_LIMIT_* settings."},
    },
)
async def ask_ai_question(
    body: AskQuestionRequest,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> AIContentResponse:
    """
    The one open-ended AI route -- see AIIntelligenceService.ask_question's
    docstring for why it's deliberately single-turn and uncached, and
    prompts.py's render_general_question for how the question text
    itself is kept as untrusted data rather than instructions.
    """
    rate_limit_ai_question(str(user.id))

    if body.scan_id is not None:
        scan = await ScanRepository(session).get_by_id(body.scan_id)
        if scan is None:
            raise NotFoundError(f"Scan {body.scan_id} was not found.")
        _ensure_can_view_scan(scan, user)

    try:
        result = await AIIntelligenceService(session).ask_question(body.question, scan_id=body.scan_id)
    except AIIntelligenceNotFoundError as exc:
        raise NotFoundError(str(exc)) from exc
    return _to_response(result)


@router.get(
    "/findings/{finding_id}/explanation",
    response_model=AIContentResponse,
    summary="AI explanation of a single finding: what it is, business/technical impact, exploitation, mitigation",
    responses={404: {"description": "Finding not found, or the caller cannot view its parent scan."}},
)
async def get_finding_explanation(
    finding_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> AIContentResponse:
    finding = await FindingRepository(session).get_by_id_with_cves(finding_id)
    if finding is None:
        raise NotFoundError(f"Finding {finding_id} was not found.")

    scan = await ScanRepository(session).get_by_id(finding.scan_id)
    if scan is None:
        raise NotFoundError(f"Finding {finding_id} was not found.")
    _ensure_can_view_scan(scan, user)

    try:
        result = await AIIntelligenceService(session).explain_finding(finding_id)
    except AIIntelligenceNotFoundError as exc:
        raise NotFoundError(str(exc)) from exc
    return _to_response(result)


async def _scan_scoped_ai_content(session: AsyncSession, user: User, scan_id: uuid.UUID, method_name: str) -> AIContentResponse:
    scan = await ScanRepository(session).get_by_id(scan_id)
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.")
    _ensure_can_view_scan(scan, user)

    try:
        result = await getattr(AIIntelligenceService(session), method_name)(scan_id)
    except AIIntelligenceNotFoundError as exc:
        raise NotFoundError(str(exc)) from exc
    return _to_response(result)


@router.get(
    "/scans/{scan_id}/executive-summary",
    response_model=AIContentResponse,
    summary="AI executive summary for leadership: business risk in plain language",
    responses={404: {"description": "Scan not found, or the caller lacks view access."}},
)
async def get_executive_summary(
    scan_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> AIContentResponse:
    return await _scan_scoped_ai_content(session, user, scan_id, "executive_summary")


@router.get(
    "/scans/{scan_id}/technical-summary",
    response_model=AIContentResponse,
    summary="AI technical summary for engineers: categories, technologies, highest-risk items",
    responses={404: {"description": "Scan not found, or the caller lacks view access."}},
)
async def get_technical_summary(
    scan_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> AIContentResponse:
    return await _scan_scoped_ai_content(session, user, scan_id, "technical_summary")


@router.get(
    "/scans/{scan_id}/risk-summary",
    response_model=AIContentResponse,
    summary="AI explanation of the scan's overall risk score and its primary driver",
    responses={404: {"description": "Scan not found, or the caller lacks view access."}},
)
async def get_risk_summary(
    scan_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> AIContentResponse:
    return await _scan_scoped_ai_content(session, user, scan_id, "risk_summary")


@router.get(
    "/scans/{scan_id}/remediation-plan",
    response_model=AIContentResponse,
    summary="AI-generated prioritized remediation plan, ordered by existing severity ranking (not reordered by the model)",
    responses={404: {"description": "Scan not found, or the caller lacks view access."}},
)
async def get_remediation_plan(
    scan_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> AIContentResponse:
    return await _scan_scoped_ai_content(session, user, scan_id, "remediation_plan")
