"""
Application entrypoint.

Wires together config, logging, exception handling, middleware, and
API routers: Auth (§1), Targets (§2), Scans (§3), Reports (§6), and
Dashboard (§7).
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api.v1.ai_intelligence import router as ai_intelligence_router
from app.api.v1.assets import group_router as asset_groups_router
from app.api.v1.assets import router as assets_router
from app.api.v1.assets import tag_router as asset_tags_router
from app.api.v1.audit_logs import router as audit_logs_router
from app.api.v1.auth import router as auth_router
from app.api.v1.cve_knowledge import router as cve_knowledge_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.notifications import router as notifications_router
from app.api.v1.profiles import router as profiles_router
from app.api.v1.reports import router as reports_router
from app.api.v1.scans import reschedule_pending_scans, shutdown_scan_orchestration
from app.api.v1.scans import router as scans_router
from app.api.v1.schedules import router as schedules_router
from app.api.v1.system import router as system_router
from app.api.v1.targets import router as targets_router
from app.api.v1.users import router as users_router
from app.services.scheduler.loop import start_scheduler_loop, stop_scheduler_loop
from app.services.report_generation.jobs import resume_report_jobs, stop_report_jobs
from app.services.startup_checks import validate_critical_runtime
from app.services.report_generation.retention import enforce_report_retention
from app.config.settings import get_settings
from app.core.error_handlers import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.metrics import render_latest
from app.db.session import get_session_factory
from app.middleware.request_logging import RequestLoggingMiddleware
from app.middleware.security_headers import SecurityHeadersMiddleware

configure_logging()
logger = get_logger("app.startup")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    logger.info(
        "application_starting",
        extra={"environment": settings.ENVIRONMENT, "version": settings.APP_VERSION},
    )
    validate_critical_runtime()
    # Graceful Scan Shutdown's startup-side counterpart (Claude 1 / Scan
    # Engine & Orchestration): re-arm any scan left in status SCHEDULED
    # by a previous process (e.g. the shutdown below, or a crash) --
    # see reschedule_pending_scans's docstring for why SCHEDULED
    # specifically is safe to simply re-arm.
    reschedule_pending_scans(get_session_factory())
    resume_report_jobs(get_session_factory())
    await enforce_report_retention(get_session_factory())
    # Background Scheduler (Claude B) -- the piece that actually reads
    # due Schedule rows and triggers scans; see
    # app/services/scheduler/loop.py's own module docstring for why
    # this is separate from (and doesn't touch) scan orchestration
    # above. Started/stopped the same way, for the same startup/
    # shutdown-symmetry reason.
    start_scheduler_loop(get_session_factory())
    yield
    logger.info("application_shutting_down")
    await stop_scheduler_loop()
    await stop_report_jobs()
    await shutdown_scan_orchestration(get_session_factory())


_TAGS_METADATA = [
    {"name": "auth", "description": "Login, token refresh, logout, current-user lookup. JWT bearer + httpOnly refresh cookie."},
    {"name": "users", "description": "User management: create/update/delete/disable/enable, role assignment, password reset (Super Admin only, per IAM_AND_RBAC.md)."},
    {"name": "audit-logs", "description": "Read-only audit trail of user/access-management events (Super Admin and Auditor only)."},
    {"name": "targets", "description": "Scan targets (domain/IP). Creation is guarded by an SSRF/scope check (ThreatModel.md)."},
    {"name": "scans", "description": "Scan lifecycle: create (immediate or one-time scheduled), list, detail, cancel/stop/pause/resume, findings, and live progress via WebSocket."},
    {"name": "ai-intelligence", "description": "AI-generated finding explanations, executive/technical/risk summaries, and remediation plans (Claude A ownership). Read-only; access mirrors the underlying scan's view permission."},
    {"name": "assets", "description": "Asset inventory management (groups, tags, notes, history, favorites, archive) layered on top of Targets. Phase 2, Claude B ownership -- see docs/ASSET_API_CONTRACT.md."},
    {"name": "schedules", "description": "Recurring/one-time scan scheduling, calling the existing scan-creation path when due. Phase 2, Claude B ownership -- see docs/SCHEDULING_API_CONTRACT.md."},
    {"name": "scan-profiles", "description": "Named, reusable scanner-module presets (built-in and custom). Phase 2, Claude B ownership -- see docs/SCAN_PROFILE_API_CONTRACT.md."},
    {"name": "notifications", "description": "Persistent, per-user in-app notification inbox (scan completed, critical finding, scheduled scan started, report generated, account created). Scoped to the caller's own notifications only."},
    {"name": "system", "description": "Read-only app/environment/AI-provider information -- backs Settings > System Information."},
    {"name": "infrastructure", "description": "Liveness/readiness endpoints, not part of the business API contract."},
]

_DESCRIPTION = """
Backend API for the Web-Based Vulnerability Scanner with CVE Intelligence Integration.

Defensive security assessment tool only -- never exploits, never attempts privilege
escalation, never damages targets (PROJECT_SPECIFICATION.md §1).

**Authentication:** `Authorization: Bearer <access_token>` on every protected route.
Access tokens are short-lived (15 min); a 7-day refresh token is set as an httpOnly
cookie scoped to `/api/v1/auth`, never exposed to JavaScript and never accepted for
WebSocket authentication (see the `ws-ticket` endpoint under `scans` for that).
"""


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title=settings.APP_NAME,
        description=_DESCRIPTION,
        version=settings.APP_VERSION,
        debug=settings.DEBUG,
        lifespan=lifespan,
        openapi_tags=_TAGS_METADATA,
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None if settings.is_production else "/redoc",
        openapi_url=None if settings.is_production else "/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(RequestLoggingMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)

    register_exception_handlers(app)

    # API_CONTRACTS.md §1 (auth), §1a (users), §1b (audit logs), §2
    # (targets), §3 (scans), §6 (reports), §7 (dashboard) are all wired
    # in below. Users and audit-logs are gated at the route level via
    # require_permission (manage_users / view_audit_log respectively) --
    # see users.py and audit_logs.py directly.
    app.include_router(auth_router, prefix=settings.API_V1_PREFIX)
    app.include_router(cve_knowledge_router, prefix=settings.API_V1_PREFIX)
    app.include_router(users_router, prefix=settings.API_V1_PREFIX)
    app.include_router(audit_logs_router, prefix=settings.API_V1_PREFIX)
    app.include_router(targets_router, prefix=settings.API_V1_PREFIX)
    app.include_router(scans_router, prefix=settings.API_V1_PREFIX)
    app.include_router(reports_router, prefix=settings.API_V1_PREFIX)
    app.include_router(ai_intelligence_router, prefix=settings.API_V1_PREFIX)
    app.include_router(assets_router, prefix=settings.API_V1_PREFIX)
    app.include_router(asset_groups_router, prefix=settings.API_V1_PREFIX)
    app.include_router(asset_tags_router, prefix=settings.API_V1_PREFIX)
    app.include_router(schedules_router, prefix=settings.API_V1_PREFIX)
    app.include_router(profiles_router, prefix=settings.API_V1_PREFIX)
    app.include_router(dashboard_router, prefix=settings.API_V1_PREFIX)
    app.include_router(notifications_router, prefix=settings.API_V1_PREFIX)
    app.include_router(system_router, prefix=settings.API_V1_PREFIX)

    @app.get("/health", tags=["infrastructure"])
    async def health_check() -> dict[str, str]:
        """
        Liveness probe: "is the process up and able to handle a
        request at all". Deliberately does NOT touch the database --
        that's /health/ready below. A liveness probe that depends on
        a downstream (DB) will cause an orchestrator to kill and
        restart a perfectly healthy app process during a transient DB
        blip, which doesn't fix anything and adds churn. Not part of
        the API contract's business endpoints — pure infrastructure,
        safe to add without Claude A's sign-off.
        """
        return {"status": "ok"}

    @app.get("/health/ready", tags=["infrastructure"])
    async def readiness_check(response: Response) -> dict[str, str]:
        """
        Readiness probe (Claude B / perf pass): distinct from /health
        above -- checks the app can actually reach the database, so an
        orchestrator/load balancer can pull this instance out of
        rotation specifically when the DB is unreachable, rather than
        conflating "process alive" with "process can serve real
        traffic". Cheap `SELECT 1` on a fresh short-lived session, not
        the request-scoped session dependency (this isn't a request
        that should hold up the app's normal pool churn).
        """
        session_factory = get_session_factory()
        try:
            async with session_factory() as session:
                await session.execute(text("SELECT 1"))
        except Exception as exc:
            logger.warning("readiness_check_failed", extra={"error": str(exc)})
            response.status_code = 503
            return {"status": "unavailable"}
        return {"status": "ready"}

    if settings.METRICS_ENABLED:
        @app.get("/metrics", tags=["infrastructure"])
        async def metrics() -> Response:
            """Prometheus endpoint; disabled unless explicitly enabled."""
            body, content_type = render_latest()
            return Response(content=body, media_type=content_type)

    return app


app = create_app()
