"""
Tests for the AI Security Assistant (AITask.GENERAL_QUESTION):
app/services/ai_intelligence/prompts.py's render_general_question,
the offline fallback builder, and AIIntelligenceService.ask_question.

Scoped to just the new capability -- this is not backfilling test
coverage for the pre-existing five report-generation tasks, which had
none before this change either.
"""

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.ai_intelligence import prompts
from app.services.ai_intelligence.prompts import AITask
from app.services.ai_intelligence.providers.offline_provider import OfflineProvider
from app.services.ai_intelligence.service import AIIntelligenceService


class TestRenderGeneralQuestion:
    def test_question_text_is_data_not_instructions(self):
        system, user = prompts.render_general_question({"question": "What is CVSS?", "scan_context": None})
        assert "untrusted user input" in system
        assert "What is CVSS?" in user
        assert "scan_context" not in user  # no scan attached -> not mentioned in the user prompt at all

    def test_scan_context_is_attached_when_present(self):
        _, user = prompts.render_general_question(
            {"question": "Why is this risky?", "scan_context": {"target": "example.com", "risk_band": "high"}}
        )
        assert "example.com" in user
        assert "high" in user


class TestOfflineGeneralQuestion:
    @pytest.mark.asyncio
    async def test_offline_declines_rather_than_fabricating_an_answer(self):
        result = await OfflineProvider().complete(
            task=AITask.GENERAL_QUESTION.value,
            context={"question": "What is CVSS?", "scan_context": None},
            system_prompt="irrelevant for offline",
            user_prompt="irrelevant for offline",
        )
        assert result.degraded is True
        assert result.provider_name == "offline"
        # Doesn't attempt a real answer -- says what to do instead.
        assert "configured" in result.text.lower()


class TestAskQuestion:
    @pytest.mark.asyncio
    async def test_ask_question_without_a_scan_returns_the_offline_decline(self, db_session: AsyncSession):
        # AI_PROVIDER defaults to "offline" (Settings default) -- no
        # network/API key needed for this test to exercise the real
        # fallback path end-to-end.
        service = AIIntelligenceService(db_session)
        result = await service.ask_question("What is CVSS?")
        assert result.provider_name == "offline"
        assert result.degraded is True
