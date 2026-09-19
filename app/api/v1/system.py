"""
System routes -- Settings expansion, System Information panel
(FINAL_POLISH_REVIEW.md's Settings section: "System Information panel"
alongside AI/Notification Settings, none of which existed before).

Just `Depends(get_current_user)`, no permission gate: every field
returned here is either already server-wide non-secret config
(APP_VERSION, ENVIRONMENT) or already exposed to any authenticated
user via GET /ai/status -- nothing new is being surfaced by putting it
in one place for the Settings page.
"""

import importlib.util
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.settings import get_settings
from app.db.session import get_db_session
from app.models.user import User
from app.models.cve import CVE
from app.schemas.system import ReadinessCheckResponse, SystemInfoResponse, SystemReadinessResponse
from app.engine.scanners.registry import MODULE_EXECUTION_ORDER, REGISTRY
from app.security.dependencies import get_current_user
from app.services.ai_intelligence.service import AIIntelligenceService

router = APIRouter(prefix="/system", tags=["system"])


@router.get(
    "/info",
    response_model=SystemInfoResponse,
    summary="App version, environment, and active AI provider -- backs Settings > System Information",
)
async def get_system_info(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> SystemInfoResponse:
    settings = get_settings()
    ai_status = await AIIntelligenceService(session).provider_status()
    return SystemInfoResponse(
        app_version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
        ai_configured_provider=ai_status["configured_provider"],
        ai_active_provider=ai_status["active_provider"],
        ai_healthy=ai_status["healthy"],
    )


@router.get(
    "/readiness",
    response_model=SystemReadinessResponse,
    summary="Runtime dependency and scanner readiness checks",
)
async def get_system_readiness(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> SystemReadinessResponse:
    """Expose actionable runtime health without leaking secrets or paths."""
    settings = get_settings()
    checks: list[ReadinessCheckResponse] = []

    try:
        await session.execute(text("SELECT 1"))
        database_ready = True
        checks.append(ReadinessCheckResponse(name="database", status="ready", message="Database connection is available.", critical=True))
    except Exception:
        database_ready = False
        checks.append(ReadinessCheckResponse(name="database", status="failed", message="Database connection is unavailable.", critical=True))

    pdf_available = importlib.util.find_spec("reportlab") is not None
    checks.append(ReadinessCheckResponse(
        name="pdf_renderer", status="ready" if pdf_available else "failed",
        message="PDF renderer is installed." if pdf_available else "ReportLab is missing; PDF export will fail.",
        critical=True,
    ))

    try:
        report_dir = Path(settings.REPORTS_STORAGE_DIR)
        report_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=report_dir, prefix="readiness-", delete=True):
            pass
        storage_ready = True
    except OSError:
        storage_ready = False
    checks.append(ReadinessCheckResponse(
        name="report_storage", status="ready" if storage_ready else "failed",
        message="Report storage is writable." if storage_ready else "Report storage cannot be written.",
        critical=True,
    ))

    missing_modules = [name for name in MODULE_EXECUTION_ORDER if name not in REGISTRY]
    checks.append(ReadinessCheckResponse(
        name="scanner_registry", status="ready" if not missing_modules else "failed",
        message=(f"All {len(MODULE_EXECUTION_ORDER)} scanner modules are registered." if not missing_modules
                 else f"Missing scanner modules: {', '.join(missing_modules)}."),
        critical=True,
    ))

    newest_cve = None
    if database_ready:
        try:
            newest_cve = (await session.execute(select(func.max(CVE.fetched_at)))).scalar_one_or_none()
        except Exception:
            pass
    if not database_ready:
        cve_status, cve_message = "warning", "CVE freshness is unavailable while the database is offline."
    elif newest_cve is None:
        cve_status, cve_message = "warning", "No CVE intelligence has been cached yet."
    else:
        age_days = max(0, (datetime.now(timezone.utc) - newest_cve).days)
        cve_status = "ready" if age_days <= 7 else "warning"
        cve_message = f"Newest cached CVE intelligence is {age_days} day(s) old."
    checks.append(ReadinessCheckResponse(name="cve_intelligence", status=cve_status, message=cve_message, critical=False))

    failed_critical = any(check.critical and check.status == "failed" for check in checks)
    warnings = any(check.status == "warning" for check in checks)
    status = "unavailable" if failed_critical else "degraded" if warnings else "ready"
    return SystemReadinessResponse(status=status, checks=checks)
