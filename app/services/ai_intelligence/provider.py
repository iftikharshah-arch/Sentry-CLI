"""
`LLMProvider` -- the one interface every AI backend implements.

Keeping this abstraction thin (a single `complete()` method taking a
system prompt + user prompt, returning plain text) is deliberate: it's
the smallest surface that OpenAI's API, any OpenAI-compatible local
server (Ollama, LM Studio, vLLM's `--api openai`), and the offline
fallback can all satisfy identically, so `service.py` never needs to
know which one it's talking to.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


class AIProviderError(Exception):
    """
    Raised by any provider when it cannot produce a completion --
    network failure, timeout, non-2xx response, missing API key, etc.
    `service.py` catches this specifically and falls back to the
    offline provider rather than letting it become a 500 -- an AI
    explanation being briefly unavailable should never block a user
    from seeing their scan results.
    """


@dataclass(frozen=True)
class CompletionResult:
    text: str
    provider_name: str
    model: str | None = None
    degraded: bool = False  # True when this is an offline/fallback result, not a live model call


class LLMProvider(ABC):
    """Every provider must expose a human-readable name and a completion method."""

    name: str = "base"

    @abstractmethod
    async def complete(
        self,
        *,
        task: str,
        context: dict,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 700,
    ) -> CompletionResult:
        """
        Returns a `CompletionResult`.

        `system_prompt`/`user_prompt` are the fully-rendered natural
        language prompts (built by `prompts.py`) that real-model
        providers (OpenAI, local) send as-is. `task` (one of
        `AITask`'s values) and `context` (the plain-dict facts the
        prompt was rendered from) are passed alongside for the
        Offline provider, which has no model to send a prompt to and
        instead runs deterministic, task-specific template logic
        directly against `context`.

        Implementations should raise `AIProviderError` on any failure
        rather than returning partial or malformed text -- `service.py`'s
        fallback logic depends on being able to catch failures cleanly
        at this boundary.
        """
        raise NotImplementedError

    async def health_check(self) -> bool:
        """
        Cheap, best-effort reachability check used by GET /ai/status.
        Default implementation assumes healthy; providers that can
        check cheaply (e.g. a local model's /health) should override.
        """
        return True
