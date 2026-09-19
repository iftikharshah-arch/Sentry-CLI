"""Scan schemas -- API_CONTRACTS.md section 3, field names/types are binding."""

import uuid
from datetime import datetime

from pydantic import BaseModel, Field, field_validator, model_validator

from app.schemas.target import TargetResponse


class ScanCreateRequest(BaseModel):
    target_id: uuid.UUID
    name: str | None = Field(default=None, max_length=120)
    port_scan_mode: str = Field(default="standard", pattern="^(fast|standard|thorough|custom)$")
    custom_ports: list[int] | None = Field(default=None, max_length=2048)
    # One-time Scheduled Scan (API_CONTRACTS.md v1.0.5). Omitted/null
    # preserves the exact pre-existing behavior: orchestration starts
    # immediately, status PENDING. If set, MUST be in the future --
    # validated at the route (app/api/v1/scans.py), not here, since it
    # needs a clock read at request time, not at schema-definition time.
    scheduled_at: datetime | None = None

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str | None) -> str | None:
        normalized = value.strip() if value else None
        return normalized or None

    @model_validator(mode="after")
    def validate_port_methodology(self):
        if self.port_scan_mode == "custom" and not self.custom_ports:
            raise ValueError("custom_ports is required when port_scan_mode is custom")
        if self.custom_ports:
            if any(port < 1 or port > 65535 for port in self.custom_ports):
                raise ValueError("custom_ports entries must be between 1 and 65535")
            self.custom_ports = sorted(set(self.custom_ports))
        if self.port_scan_mode != "custom":
            self.custom_ports = None
        return self


class ScanSummaryResponse(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    target_value: str
    name: str | None = None
    port_scan_mode: str = "standard"
    status: str
    progress_percentage: int
    created_at: datetime
    created_by: uuid.UUID
    # Scan Queue Improvements / One-time Scheduled Scan (v1.0.5).
    # `queue_position` is 1-indexed and only non-null while status is
    # PENDING and a concurrency slot isn't free yet; null in every
    # other case (already running, terminal, or scheduled-but-not-due).
    scheduled_at: datetime | None = None
    queue_position: int | None = None


class ScanModuleResponse(BaseModel):
    module_name: str
    status: str
    summary: str | None
    error_message: str | None


class CVERefResponse(BaseModel):
    cve_id: str
    cvss_score: float | None
    confidence: str  # 'HIGH' | 'MEDIUM' | 'LOW' -- ADR-0013 / CVE_CORRELATION.md section 5


class FindingResponse(BaseModel):
    id: uuid.UUID
    module_name: str
    category: str
    title: str
    description: str
    severity: str
    cvss_score: float | None
    evidence: str | None
    confidence: str
    verification_status: str
    finding_type: str
    manual_verification_required: bool
    detection_method: str | None
    affected_url: str | None
    parameter_name: str | None
    request_evidence: dict | None
    response_evidence: dict | None
    cves: list[CVERefResponse] = []


class PortInfo(BaseModel):
    port: int
    protocol: str
    service: str | None
    state: str
    confidence: str | None = None
    verification_method: str | None = None
    attempts: int = 0
    application_protocol_confirmed: bool = False
    application_verification: str | None = None


class ServiceInfo(BaseModel):
    port: int
    service_name: str | None
    version: str | None


class TechnologyInfo(BaseModel):
    name: str
    version: str | None
    category: str


class ScanDetailResponse(BaseModel):
    id: uuid.UUID
    name: str | None = None
    port_scan_mode: str = "standard"
    custom_ports: list[int] | None = None
    target: TargetResponse
    status: str
    progress_percentage: int
    current_module: str | None
    overall_risk_score: float | None
    started_at: datetime | None
    completed_at: datetime | None
    created_by: uuid.UUID
    modules: list[ScanModuleResponse]
    findings: list[FindingResponse]
    # ADR-0019 / API_CONTRACTS.md v1.0.4: sourced from port_scanner /
    # service_scanner / technology_scanner's respective scan_modules
    # raw_data. Empty lists (not null, not omitted) if the source
    # module hasn't run yet or produced nothing -- see
    # app/api/v1/scans.py's _extract_ports_services_technologies.
    ports: list[PortInfo]
    services: list[ServiceInfo]
    technologies: list[TechnologyInfo]
    # Live Scan Progress / Scan Queue Improvements / One-time Scheduled
    # Scan (API_CONTRACTS.md v1.0.5). Computed the same way (and via the
    # same shared helper) as the WS broadcast payload -- see
    # app/services/scan_manager/progress.py's module docstring for why
    # that consistency matters. `eta_seconds` is a rough estimate (see
    # that module) and 0 once terminal; both are null for a scan that
    # hasn't started yet (PENDING/SCHEDULED) or is currently PAUSED.
    elapsed_seconds: int | None = None
    eta_seconds: int | None = None
    modules_completed: int = 0
    modules_total: int = 0
    scheduled_at: datetime | None = None
    queue_position: int | None = None


class ScanCancelResponse(BaseModel):
    id: uuid.UUID
    status: str
    cancellation_requested: bool


class ScanControlResponse(BaseModel):
    """
    Shared response shape for the three new lifecycle-control endpoints
    (Stop, Pause, Resume) -- API_CONTRACTS.md v1.0.5. `ScanCancelResponse`
    above is left as-is (unchanged existing contract for the pre-existing
    Cancel endpoint) rather than retrofitted to this shape, so no
    existing client/test depending on its exact fields breaks.
    """

    id: uuid.UUID
    status: str
    cancellation_requested: bool
    pause_requested: bool


class WSTicketResponse(BaseModel):
    ticket: str
    expires_in: int
