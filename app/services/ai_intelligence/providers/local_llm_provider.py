"""
Local LLM provider -- targets any self-hosted server that speaks the
same `/v1/chat/completions` shape OpenAI does (Ollama's OpenAI-compat
mode, LM Studio, vLLM's `--served-model-name` + OpenAI API server,
text-generation-webui's openai extension, etc). This is what
PROJECT_SPECIFICATION.md's "future-proof: support offline/local LLM"
requirement maps to -- no vendor lock-in, no API key required, network
call stays inside the deployer's own infrastructure.

Deliberately NOT using the `openai` Python SDK for this (or for
OpenAIProvider) -- both providers speak the same wire format, so one
small `httpx` client covers both without adding a heavy SDK dependency
that would need sign-off in requirements.txt.
"""

from __future__ import annotations

import httpx

from app.services.ai_intelligence.provider import AIProviderError, CompletionResult, LLMProvider


class LocalLLMProvider(LLMProvider):
    name = "local"

    def __init__(self, *, base_url: str, model: str, timeout_seconds: float = 30.0, api_key: str | None = None):
        if not base_url:
            raise AIProviderError("Local LLM provider selected but no base URL is configured.")
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout_seconds = timeout_seconds
        self._api_key = api_key

    async def complete(
        self,
        *,
        task: str,
        context: dict,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int = 700,
    ) -> CompletionResult:
        payload = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": max_tokens,
            "temperature": 0.2,
        }
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        try:
            async with httpx.AsyncClient(timeout=self._timeout_seconds) as client:
                response = await client.post(f"{self._base_url}/chat/completions", json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise AIProviderError(f"Local LLM request to {self._base_url} failed: {exc}") from exc

        if response.status_code != 200:
            raise AIProviderError(f"Local LLM returned HTTP {response.status_code}: {response.text[:500]}")

        try:
            data = response.json()
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, ValueError) as exc:
            raise AIProviderError(f"Local LLM response did not match the expected shape: {exc}") from exc

        return CompletionResult(text=text.strip(), provider_name=self.name, model=self._model)

    async def health_check(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                response = await client.get(f"{self._base_url}/models")
            return response.status_code == 200
        except httpx.HTTPError:
            return False
