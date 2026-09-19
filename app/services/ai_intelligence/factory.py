"""
Provider factory -- the only place that reads `Settings.AI_PROVIDER`
and decides which `LLMProvider` implementation `service.py` talks to.
"""

from __future__ import annotations

from app.config.settings import Settings
from app.services.ai_intelligence.provider import AIProviderError, LLMProvider
from app.services.ai_intelligence.providers.local_llm_provider import LocalLLMProvider
from app.services.ai_intelligence.providers.offline_provider import OfflineProvider
from app.services.ai_intelligence.providers.openai_provider import OpenAIProvider


def build_provider(settings: Settings) -> LLMProvider:
    """
    Builds the configured primary provider. Never raises for `offline`
    (always constructible). `openai`/`local` can raise `AIProviderError`
    at construction time (e.g. missing API key) -- `service.py` catches
    that the same way it catches a runtime failure and falls back to
    Offline, so a misconfiguration degrades gracefully rather than
    crashing the app at import time.
    """
    provider_name = settings.AI_PROVIDER.lower()

    if provider_name == "openai":
        return OpenAIProvider(
            api_key=settings.OPENAI_API_KEY.get_secret_value() if settings.OPENAI_API_KEY else "",
            model=settings.OPENAI_MODEL,
            timeout_seconds=settings.AI_REQUEST_TIMEOUT_SECONDS,
        )
    if provider_name == "local":
        return LocalLLMProvider(
            base_url=settings.LOCAL_LLM_BASE_URL,
            model=settings.LOCAL_LLM_MODEL,
            timeout_seconds=settings.AI_REQUEST_TIMEOUT_SECONDS,
            api_key=settings.LOCAL_LLM_API_KEY.get_secret_value() if settings.LOCAL_LLM_API_KEY else None,
        )
    if provider_name == "offline":
        return OfflineProvider()

    raise AIProviderError(
        f"Unknown AI_PROVIDER '{settings.AI_PROVIDER}'. Must be one of: openai, local, offline."
    )
