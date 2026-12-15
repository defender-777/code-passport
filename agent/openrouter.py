"""OpenRouter API client for configurable model selection and code generation.

The model is configurable via ``OPENROUTER_MODEL`` or per call, so the rest of
the application never depends on a specific model.
"""

from __future__ import annotations

import os
import re
from typing import Any

import httpx

DEFAULT_MODEL = "openai/gpt-4o-mini"
DEFAULT_BASE_URL = "https://openrouter.ai/api/v1"


class OpenRouterError(RuntimeError):
    """Structured OpenRouter failure."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str = "openrouter_error",
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.details = details

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": False,
            "error": self.message,
            "code": self.code,
            "status_code": self.status_code,
        }


_CODE_FENCE = re.compile(r"^```[a-zA-Z0-9_+-]*\s*\n?(.*?)\n?```\s*$", re.DOTALL)


def strip_code_fences(text: str) -> str:
    """Remove a single surrounding markdown code fence if present."""
    cleaned = text.strip()
    match = _CODE_FENCE.match(cleaned)
    if match:
        return match.group(1).strip() + "\n"
    return cleaned


class OpenRouterClient:
    """Minimal reusable OpenRouter chat-completions client (sync)."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        *,
        base_url: str | None = None,
        timeout: float | None = None,
        site_url: str | None = None,
        app_name: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("OPENROUTER_API_KEY")
        self.model = model or os.getenv("OPENROUTER_MODEL") or DEFAULT_MODEL
        self.base_url = (
            base_url or os.getenv("OPENROUTER_BASE_URL") or DEFAULT_BASE_URL
        ).rstrip("/")
        self.timeout = timeout or float(os.getenv("OPENROUTER_TIMEOUT", "60"))
        self.site_url = site_url or os.getenv("OPENROUTER_SITE_URL")
        self.app_name = app_name or os.getenv("OPENROUTER_APP_NAME", "Code Passport")
        self._transport = transport

    def is_configured(self) -> bool:
        return bool(self.api_key)

    def set_model(self, model: str) -> None:
        """Swap the active model without touching callers."""
        if not model:
            raise ValueError("model must be a non-empty string")
        self.model = model

    def _headers(self) -> dict[str, str]:
        if not self.api_key:
            raise OpenRouterError(
                "OPENROUTER_API_KEY is not configured",
                code="missing_api_key",
            )
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        if self.site_url:
            headers["HTTP-Referer"] = self.site_url
        if self.app_name:
            headers["X-Title"] = self.app_name
        return headers

    def chat(
        self,
        messages: list[dict[str, str]],
        *,
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int | None = 2048,
        response_format: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit chat messages to OpenRouter and normalize the response."""
        if not messages:
            raise OpenRouterError("messages must not be empty", code="invalid_request")
        payload: dict[str, Any] = {
            "model": model or self.model,
            "messages": messages,
            "temperature": temperature,
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if response_format is not None:
            payload["response_format"] = response_format

        try:
            with httpx.Client(
                timeout=self.timeout, transport=self._transport
            ) as client:
                response = client.post(
                    f"{self.base_url}/chat/completions",
                    headers=self._headers(),
                    json=payload,
                )
        except OpenRouterError:
            raise
        except httpx.TimeoutException as exc:
            raise OpenRouterError(
                "OpenRouter request timed out", code="timeout"
            ) from exc
        except httpx.HTTPError as exc:
            raise OpenRouterError(
                f"OpenRouter request failed: {exc}", code="network_error"
            ) from exc

        if response.status_code >= 400:
            detail: Any
            try:
                detail = response.json()
            except Exception:  # noqa: BLE001
                detail = response.text[:500]
            message = "OpenRouter API error"
            if isinstance(detail, dict):
                err = detail.get("error")
                if isinstance(err, dict) and err.get("message"):
                    message = f"OpenRouter API error: {err['message']}"
                elif isinstance(err, str):
                    message = f"OpenRouter API error: {err}"
            raise OpenRouterError(
                message,
                status_code=response.status_code,
                code="api_error",
                details=detail,
            )

        try:
            data = response.json()
        except Exception as exc:  # noqa: BLE001
            raise OpenRouterError(
                "OpenRouter returned non-JSON response", code="invalid_response"
            ) from exc

        return self.parse_response(data)

    @staticmethod
    def parse_response(data: dict[str, Any]) -> dict[str, Any]:
        """Extract content, model and usage from an OpenRouter response."""
        if not isinstance(data, dict):
            raise OpenRouterError("Invalid OpenRouter response body", code="invalid_response")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise OpenRouterError(
                "OpenRouter response has no choices", code="invalid_response"
            )
        first = choices[0] or {}
        message = first.get("message") or {}
        content = message.get("content")
        if content is None:
            content = ""
        if isinstance(content, list):
            # Some models return content parts.
            content = "".join(
                part.get("text", "") if isinstance(part, dict) else str(part)
                for part in content
            )
        return {
            "content": content,
            "model": data.get("model"),
            "id": data.get("id"),
            "finish_reason": first.get("finish_reason"),
            "usage": data.get("usage") or {},
        }

    def generate_code(
        self,
        prompt: str,
        *,
        language: str = "python",
        system_prompt: str | None = None,
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int | None = 2048,
    ) -> dict[str, Any]:
        """Generate source code for a prompt and return parsed, JSON-safe metadata."""
        if not prompt or not prompt.strip():
            raise OpenRouterError("prompt must not be empty", code="invalid_request")
        system = system_prompt or (
            "You are a precise code generation assistant. Return only valid "
            f"{language} source code for the requested task, with no prose."
        )
        result = self.chat(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        code = strip_code_fences(result["content"])
        return {
            "ok": True,
            "code": code,
            "language": language,
            "model": result["model"] or model or self.model,
            "usage": result["usage"],
            "finish_reason": result["finish_reason"],
            "response_id": result["id"],
            "prompt": prompt,
        }
