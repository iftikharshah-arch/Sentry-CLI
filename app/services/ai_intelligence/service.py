"""
AIIntelligenceService -- the single entry point AI Intelligence's API
routes call. Owns:
  - Building plain-dict `context` for each task from Finding/Scan rows
    (reusing app.services.report_generation.data_assembler.assemble()
    for scan-level data, rather than re-querying/re-deriving ports/
    services/technologies/risk fields a second time -- one source of
    truth for "what does this scan's data look like").
  - Calling the configured provider, with automatic fallback to
    Offline on any `AIProviderError` (a model being down should never
    turn into a 500 for the end user -- see module docstring in
    provider.py).
  - A small in-process TTL cache, since the same finding/scan explanation
    is requested repeatedly (page revisits, multiple users viewing the
    same report) and every real-model call costs money/latency.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from app.config.settings import Settings, get_settings
from app.services.ai_intelligence import prompts
from app.services.ai_intelligence.factory import build_provider
from app.services.ai_intelligence.grounding import find_ungrounded_claims
from app.services.ai_intelligence.prompts import AITask
from app.services.ai_intelligence.provider import AIProviderError, CompletionResult, LLMProvider
from app.services.ai_intelligence.providers.offline_provider import OfflineProvider
from app.services.report_generation import data_assembler


class AIIntelligenceNotFoundError(Exception):
    """Raised when the finding/scan an AI route was asked about doesn't exist."""


@dataclass(frozen=True)
class _CacheEntry:
    result: CompletionResult
    expires_at: float


# Process-local cache: {cache_key: _CacheEntry}. Deliberately a plain dict,
# not Redis/DB -- see app/services/ai_intelligence/__init__.py's non-goals
# note on why a durable cache is out of scope for this pass. Safe under
# FastAPI's single-process-per-worker model; a multi-worker deployment
# just means each worker warms its own cache independently, which is a
# correctness-neutral, acceptable tradeoff for a text cache like this.
_cache: dict[str, _CacheEntry] = {}


def _cache_get(key: str) -> CompletionResult | None:
    entry = _cache.get(key)
    if entry is None:
        return None
    if entry.expires_at < time.monotonic():
        _cache.pop(key, None)
        return None
    return entry.result


def _cache_set(key: str, result: CompletionResult, ttl_seconds: int) -> None:
    _cache[key] = _CacheEntry(result=result, expires_at=time.monotonic() + ttl_seconds)


class AIIntelligenceService:
    def __init__(self, session: AsyncSession, settings: Settings | None = None):
        self.session = session
        self.settings = settings or get_settings()

    async def _run(self, task: AITask, context: dict, cache_key: str) -> CompletionResult:
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached

        system_prompt, user_prompt = prompts.render(task, context)
        provider = self._build_primary_provider()

        try:
            result = await provider.complete(
                task=task.value,
                context=context,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                max_tokens=self.settings.AI_MAX_TOKENS,
            )
        except AIProviderError:
            # Graceful degrade -- see provider.py's AIProviderError docstring.
            # Offline never raises, so this is guaranteed to succeed.
            result = await OfflineProvider().complete(
                task=task.value,
                context=context,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                max_tokens=self.settings.AI_MAX_TOKENS,
            )

        # Prompts reduce hallucinations but cannot guarantee grounding. Reject a
        # live-model response when it introduces machine-verifiable identifiers
        # absent from the closed context and replace it with deterministic output.
        violations = find_ungrounded_claims(result.text, context)
        if violations and result.provider_name != "offline":
            result = await OfflineProvider().complete(
                task=task.value,
                context=context,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                max_tokens=self.settings.AI_MAX_TOKENS,
            )

        _cache_set(cache_key, result, self.settings.AI_CACHE_TTL_SECONDS)
        return result

    def _build_primary_provider(self) -> LLMProvider:
        try:
            return build_provider(self.settings)
        except AIProviderError:
            # Misconfigured (e.g. AI_PROVIDER=openai with no API key) --
            # degrade to Offline at construction time too, same reasoning
            # as a runtime failure.
            return OfflineProvider()

    async def provider_status(self) -> dict:
        """Backs GET /ai/status -- lets the frontend show which mode is active."""
        configured_name = self.settings.AI_PROVIDER.lower()
        provider = self._build_primary_provider()
        healthy = await provider.health_check() if provider.name != "offline" else True
        return {
            "configured_provider": configured_name,
            "active_provider": provider.name,
            "healthy": healthy,
            "model": getattr(provider, "_model", None),
        }

    # ------------------------------------------------------------------
    # Context builders + public task methods
    # ------------------------------------------------------------------

    async def explain_finding(self, finding_id: uuid.UUID) -> CompletionResult:
        from app.repositories.finding_repository import FindingRepository

        finding = await FindingRepository(self.session).get_by_id_with_cves(finding_id)
        if finding is None:
            raise AIIntelligenceNotFoundError(f"Finding {finding_id} was not found.")

        context = {
            "title": finding.title,
            "category": finding.category,
            "severity": finding.severity,
            "description": finding.description,
            "evidence": finding.evidence,
            "affected_url": getattr(finding, "affected_url", None),
            "parameter_name": getattr(finding, "parameter_name", None),
            "confidence": getattr(finding, "confidence", None),
            "verification_status": getattr(finding, "verification_status", None),
            "cvss_score": float(finding.cvss_score) if finding.cvss_score is not None else None,
            "cves": [
                {
                    "cve_id": link.cve.cve_id,
                    "description": link.cve.description,
                    "cvss_score": float(link.cve.cvss_score) if link.cve.cvss_score is not None else None,
                    "confidence": link.confidence,
                }
                for link in finding.cve_links
            ],
        }
        return await self._run(AITask.FINDING_EXPLANATION, context, f"finding_explanation:{finding_id}")

    async def _assembled_scan_context(self, scan_id: uuid.UUID):
        assembled = await data_assembler.assemble(self.session, scan_id)
        if assembled is None:
            raise AIIntelligenceNotFoundError(f"Scan {scan_id} was not found.")
        return assembled

    @staticmethod
    def _counts_by_severity(assembled) -> dict:
        return {sev: len(findings) for sev, findings in assembled.findings_by_severity.items()}

    async def executive_summary(self, scan_id: uuid.UUID) -> CompletionResult:
        assembled = await self._assembled_scan_context(scan_id)
        context = {
            "target": assembled.target_value,
            "total_findings": len(assembled.all_findings_flat),
            "counts_by_severity": self._counts_by_severity(assembled),
            "risk_overall_score": assembled.risk_overall_score,
            "risk_band": assembled.risk_band,
            "risk_primary_driver": assembled.risk_primary_driver,
        }
        return await self._run(AITask.EXECUTIVE_SUMMARY, context, f"executive_summary:{scan_id}")

    async def technical_summary(self, scan_id: uuid.UUID) -> CompletionResult:
        assembled = await self._assembled_scan_context(scan_id)
        context = {
            "target": assembled.target_value,
            "total_findings": len(assembled.all_findings_flat),
            "counts_by_severity": self._counts_by_severity(assembled),
            "technologies": assembled.technologies,
            "ports": assembled.ports,
            "top_findings": assembled.risk_top_findings,
        }
        return await self._run(AITask.TECHNICAL_SUMMARY, context, f"technical_summary:{scan_id}")

    async def risk_summary(self, scan_id: uuid.UUID) -> CompletionResult:
        assembled = await self._assembled_scan_context(scan_id)
        context = {
            "risk_overall_score": assembled.risk_overall_score,
            "risk_band": assembled.risk_band,
            "risk_primary_driver": assembled.risk_primary_driver,
            "top_findings": assembled.risk_top_findings,
        }
        return await self._run(AITask.RISK_SUMMARY, context, f"risk_summary:{scan_id}")

    async def ask_question(self, question: str, *, scan_id: uuid.UUID | None = None) -> CompletionResult:
        """
        AI Security Assistant -- the one open-ended task (AITask.GENERAL_QUESTION).

        Deliberately NOT cached and NOT given a conversation history:
          - Caching by question text would mean two different users
            (or the same user twice) asking near-identical questions
            get a byte-identical cached answer with no indication it's
            reused -- fine for "summarize this scan" (the scan is the
            same object either way), wrong for a Q&A surface where the
            reasonable expectation is a fresh answer per ask.
          - Threading multi-turn history through here would need this
            method (and the route calling it) to accept and validate an
            arbitrary-length prior-messages list, which is real,
            unbounded surface area FINAL_POLISH_REVIEW.md's own
            AI Security Assistant section flags as an open question
            ("conversation history/context management") rather than a
            settled design -- out of scope for this pass. Each call is
            independent; a frontend chat-style UI can still show a
            running list of past Q&A pairs client-side, it just isn't
            given to the model as context on the next question.
        `scan_id` is optional: when given, the caller (route layer) has
        already checked the user can view that scan, and its summary
        data is attached so "what's driving this scan's risk score"
        style questions work; when omitted this is a pure knowledge
        question (e.g. "what's the difference between XSS and CSRF").
        """
        scan_context = None
        if scan_id is not None:
            assembled = await self._assembled_scan_context(scan_id)
            scan_context = {
                "target": assembled.target_value,
                "total_findings": len(assembled.all_findings_flat),
                "counts_by_severity": self._counts_by_severity(assembled),
                "risk_overall_score": assembled.risk_overall_score,
                "risk_band": assembled.risk_band,
                "risk_primary_driver": assembled.risk_primary_driver,
            }

        context = {"question": question, "scan_context": scan_context}
        system_prompt, user_prompt = prompts.render(AITask.GENERAL_QUESTION, context)
        provider = self._build_primary_provider()

        try:
            return await provider.complete(
                task=AITask.GENERAL_QUESTION.value,
                context=context,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                max_tokens=self.settings.AI_MAX_TOKENS,
            )
        except AIProviderError:
            return await OfflineProvider().complete(
                task=AITask.GENERAL_QUESTION.value,
                context=context,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                max_tokens=self.settings.AI_MAX_TOKENS,
            )

    async def remediation_plan(self, scan_id: uuid.UUID, *, max_items: int = 10) -> CompletionResult:
        assembled = await self._assembled_scan_context(scan_id)
        # Pre-sorted by severity (critical -> info, data_assembler's fixed
        # _SEVERITY_ORDER) so prompts.py can tell the model not to reorder.
        ordered_findings = []
        for severity_bucket in assembled.findings_by_severity.values():
            ordered_findings.extend(severity_bucket)

        context = {
            "findings": [
                {"title": f["title"], "severity": f["severity"], "category": f["category"]}
                for f in ordered_findings[:max_items]
            ],
            "omitted_count": max(0, len(ordered_findings) - max_items),
        }
        return await self._run(AITask.REMEDIATION_PLAN, context, f"remediation_plan:{scan_id}:{max_items}")
