"""System Information schema -- Settings expansion, System Information panel."""

from pydantic import BaseModel


class SystemInfoResponse(BaseModel):
    app_version: str
    environment: str
    # Reuses AIIntelligenceService.provider_status()'s own fields rather
    # than re-deriving them -- one source of truth for "which AI mode is
    # active", same object GET /ai/status already returns. Settings'
    # System Information panel and AI Settings section can therefore
    # both point at the same numbers even though they're two different
    # UI sections.
    ai_configured_provider: str
    ai_active_provider: str
    ai_healthy: bool


class ReadinessCheckResponse(BaseModel):
    name: str
    status: str
    message: str
    critical: bool


class SystemReadinessResponse(BaseModel):
    status: str
    checks: list[ReadinessCheckResponse]
