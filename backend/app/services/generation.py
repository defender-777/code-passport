from dataclasses import dataclass
import hashlib
from datetime import datetime, timezone
from typing import Protocol

import httpx

from app.schemas import GenerationRequest


@dataclass(frozen=True)
class GeneratedCode:
    source_code: str
    language: str
    ai_model: str | None
    prompt_hash: str
    content_hash: str
    requested_model: str | None = None
    provider: str | None = None
    provider_response_id: str | None = None
    temperature: float | None = None
    usage: dict | None = None
    finish_reason: str | None = None
    provider_metadata: dict | None = None
    generation_timestamp: str | None = None


class GenerationService(Protocol):
    async def generate(self, request: GenerationRequest) -> GeneratedCode: ...


class GenerationUnavailableError(RuntimeError):
    pass


class UnconfiguredGenerationService:
    async def generate(self, request: GenerationRequest) -> GeneratedCode:
        raise GenerationUnavailableError(
            "Code generation is not configured. Set OPENROUTER_API_KEY on the server."
        )


class OpenRouterGenerationService:
    """Server-side OpenRouter adapter. API keys are never accepted from the browser."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://openrouter.ai/api/v1",
        default_model: str = "openrouter/free",
        timeout_seconds: float = 90.0,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._default_model = default_model
        self._timeout = timeout_seconds

    async def generate(self, request: GenerationRequest) -> GeneratedCode:
        if not self._api_key.strip():
            raise GenerationUnavailableError("OpenRouter is not configured.")
        model = self._default_model
        payload = {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a software engineering assistant. Return only the "
                        "requested source code. Do not include Markdown fences or "
                        "explanatory prose."
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        f"Write {request.language} code for the following request:\n\n"
                        f"{request.prompt}"
                    ),
                },
            ],
            "temperature": 0.2,
        }
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.post(
                    f"{self._base_url}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self._api_key}",
                        "Content-Type": "application/json",
                        "HTTP-Referer": "https://codepassport.dev",
                        "X-Title": "Code Passport",
                    },
                    json=payload,
                )
                response.raise_for_status()
                data = response.json()
            message = data["choices"][0]["message"]
            content = message.get("content")
            if isinstance(content, list):
                # Some OpenAI-compatible providers return content as typed text parts.
                text_parts = [
                    part.get("text", "")
                    for part in content
                    if isinstance(part, dict) and part.get("type") == "text"
                ]
                source_code = "\n".join(
                    part for part in text_parts if isinstance(part, str)
                )
            else:
                source_code = content
            # The actual model is whatever the provider reports in the
            # response. Never present the requested model as the actual one:
            # if the response omits it, the actual model is unavailable.
            raw_model = data.get("model")
            returned_model = str(raw_model) if raw_model else None
            provider_response_id = data.get("id")
            usage = data.get("usage") if isinstance(data.get("usage"), dict) else None
            choice = data.get("choices", [{}])[0]
            finish_reason = (
                choice.get("finish_reason") if isinstance(choice, dict) else None
            )
            provider_metadata = data.get("provider_metadata") or data.get("provider")
            if not isinstance(provider_metadata, dict):
                provider_metadata = None
        except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError) as exc:
            raise GenerationUnavailableError(
                "The configured AI provider could not complete code generation."
            ) from exc
        if not isinstance(source_code, str) or not source_code.strip():
            raise GenerationUnavailableError("The AI provider returned empty code.")
        provider = None
        if provider_metadata and isinstance(provider_metadata.get("name"), str):
            provider = provider_metadata["name"]
        if provider is None and returned_model and "/" in returned_model:
            provider = returned_model.split("/", 1)[0]
        return GeneratedCode(
            source_code=source_code.strip(),
            language=request.language,
            ai_model=returned_model,
            prompt_hash=hashlib.sha256(request.prompt.encode("utf-8")).hexdigest(),
            content_hash=hashlib.sha256(
                source_code.strip().encode("utf-8")
            ).hexdigest(),
            requested_model=model,
            provider=provider,
            provider_response_id=str(provider_response_id)
            if provider_response_id
            else None,
            temperature=0.2,
            usage=usage,
            finish_reason=str(finish_reason) if finish_reason else None,
            provider_metadata=provider_metadata,
            generation_timestamp=datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        )
