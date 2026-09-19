"""
OpenAI provider -- calls the real OpenAI Chat Completions API directly
over `httpx` (already a project dependency for the scanner modules;
no new dependency added for this).
"""

from __future__ import annotations

import httpx

from app.services.ai_intelligence.provider import AIProviderError, CompletionResult, LLMProvider

_CHAT_COMPLETIONS_PATH = "/chat/completions"


class OpenAIProvider(LLMProvider):
    name = "openai"

    def __init__(self, *, api_key: str, model: str, base_url: str = "https://api.openai.com/v1", timeout_seconds: float = 20.0):
        if not api_key:
            raise AIProviderError("OpenAI provider selected but no API key is configured.")
        self._api_key = api_key
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._timeout_seconds = timeout_seconds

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
            "temperature": 0.2,  # low temperature: this is analytical/factual output, not creative writing
        }
        headers = {"Authorization": f"Bearer {self._api_key}", "Content-Type": "application/json"}

        try:
            async with httpx.AsyncClient(timeout=self._timeout_seconds) as client:
                response = await client.post(f"{self._base_url}{_CHAT_COMPLETIONS_PATH}", json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise AIProviderError(f"OpenAI request failed: {exc}") from exc

        if response.status_code != 200:
            raise AIProviderError(f"OpenAI returned HTTP {response.status_code}: {response.text[:500]}")

        try:
            data = response.json()
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, ValueError) as exc:
            raise AIProviderError(f"OpenAI response did not match the expected shape: {exc}") from exc

        return CompletionResult(text=text.strip(), provider_name=self.name, model=self._model)
