"""AI Intelligence response schemas -- Claude A ownership."""

import uuid

from pydantic import BaseModel, Field


class AIContentResponse(BaseModel):
    """
    Common envelope for every generated-text AI endpoint (finding
    explanation, executive/technical/risk summary, remediation plan).

    `degraded=True` means the offline/rule-based fallback produced this
    text (either because AI_PROVIDER=offline was configured, or a real
    provider failed and this is the automatic fallback) -- the frontend
    should show a subtle "basic mode" indicator in that case rather than
    presenting templated text as a live model's output.
    """

    content: str
    provider: str
    model: str | None = None
    degraded: bool


class AIStatusResponse(BaseModel):
    configured_provider: str
    active_provider: str
    healthy: bool
    model: str | None = None


class AskQuestionRequest(BaseModel):
    """
    AI Security Assistant (POST /ai/ask). `question` is free text --
    length-capped here (not just at the UI layer) since this is the
    one AI route that takes arbitrary user input directly into a
    prompt rather than server-derived finding/scan data; a short cap
    also bounds per-request token cost on a route that, unlike the
    other five tasks, is explicitly uncached (service.py's
    `ask_question`).
    """

    question: str = Field(min_length=1, max_length=1000)
    # Optional: attaches a scan's summary as context so questions like
    # "why is this scan's risk score high" work. The route checks the
    # caller can view this scan before it's used -- see
    # app/api/v1/ai_intelligence.py.
    scan_id: uuid.UUID | None = None
