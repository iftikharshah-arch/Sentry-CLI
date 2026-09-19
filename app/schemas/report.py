"""Report schemas -- API_CONTRACTS.md section 6."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class ReportGenerateResponse(BaseModel):
    scan_id: uuid.UUID
    format: str
    status: str
    job_id: uuid.UUID | None = None


class ReportJobStatusResponse(BaseModel):
    job_id: uuid.UUID
    scan_id: uuid.UUID
    format: str
    status: str
    attempts: int
    error_message: str | None


# --- Reports Center (dashboard/list tier) -----------------------------
#
# Everything below backs the new GET /reports and GET /reports/stats/summary
# endpoints (see app/api/v1/reports.py). These are genuinely new surface
# area -- FINAL_POLISH_REVIEW.md item 7 -- there was previously no
# aggregate view over reports at all, only per-scan generate/fetch.
# Deliberately its own small schema block rather than folding into
# ReportGenerateResponse, since a *generated report* (this) and a
# *report-generation request's status* (that) are different concepts
# that happen to share a table.


class ReportListItem(BaseModel):
    """One row of the Reports Center's list view -- a single generated report."""

    id: uuid.UUID
    scan_id: uuid.UUID
    format: str
    generated_at: datetime
    generated_by: uuid.UUID
    # Denormalized from the report's parent scan/target so the list view
    # doesn't need a second round-trip per row just to show what was
    # scanned -- same "join once, shape for the UI" reasoning already
    # used by ScanSummaryResponse elsewhere in this schema package.
    target_value: str
    target_type: str
    scan_status: str


class ReportFormatCounts(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    pdf: int
    json_count: int = Field(alias="json")


class ReportCategoryCount(BaseModel):
    category: str
    count: int


class ReportStatsResponse(BaseModel):
    """
    Backs the Reports Center's Statistics/Categories panels.

    `top_categories` counts Finding.category occurrences across scans
    that have at least one generated report -- a different axis from
    DashboardSummaryResponse.severity_distribution (severity, not
    category, and org-wide rather than report-scoped), not a
    duplicate of it.
    """

    total_reports: int
    reports_by_format: ReportFormatCounts
    reports_this_month: int
    top_categories: list[ReportCategoryCount]
