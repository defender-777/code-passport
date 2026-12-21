import asyncio
import hashlib

import httpx
import pytest

from app.schemas import GenerationRequest
from app.services.generation import (
    GenerationUnavailableError,
    OpenRouterGenerationService,
)


class FakeResponse:
    def raise_for_status(self):
        return None

    def json(self):
        return {
            "model": "openai/gpt-4o-mini",
            "choices": [{"message": {"content": "print('generated')\n"}}],
        }


def test_openrouter_uses_server_config_and_computes_hashes(monkeypatch):
    calls = {}

    class FakeAsyncClient:
        def __init__(self, timeout):
            calls["timeout"] = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, url, headers, json):
            calls.update(url=url, headers=headers, payload=json)
            return FakeResponse()

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    service = OpenRouterGenerationService(
        api_key="server-secret",
        base_url="https://openrouter.test/api/v1/",
        default_model="openai/gpt-4o-mini",
        timeout_seconds=17,
    )
    prompt = "write a greeting"
    result = asyncio.run(
        service.generate(GenerationRequest(prompt=prompt, language="python"))
    )

    assert calls["url"] == "https://openrouter.test/api/v1/chat/completions"
    assert calls["headers"]["Authorization"] == "Bearer server-secret"
    assert calls["payload"]["model"] == "openai/gpt-4o-mini"
    assert calls["timeout"] == 17
    assert result.ai_model == "openai/gpt-4o-mini"
    assert result.prompt_hash == hashlib.sha256(prompt.encode()).hexdigest()
    assert (
        result.content_hash == hashlib.sha256(result.source_code.encode()).hexdigest()
    )
    assert "server-secret" not in repr(result)


@pytest.mark.parametrize(
    "failure", [httpx.ReadTimeout("slow"), httpx.ConnectError("offline")]
)
def test_openrouter_provider_failures_are_safe_and_truthful(monkeypatch, failure):
    class FailingAsyncClient:
        def __init__(self, timeout):
            self.timeout = timeout

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, *args, **kwargs):
            raise failure

    monkeypatch.setattr(httpx, "AsyncClient", FailingAsyncClient)
    service = OpenRouterGenerationService(api_key="do-not-leak")

    async def generate():
        await service.generate(
            GenerationRequest(prompt="write a greeting", language="python")
        )

    with pytest.raises(GenerationUnavailableError) as error:
        asyncio.run(generate())
    assert (
        str(error.value)
        == "The configured AI provider could not complete code generation."
    )
    assert "do-not-leak" not in str(error.value)


def test_openrouter_free_router_default_and_text_part_response(monkeypatch):
    calls = {}

    class FreeRouterResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "model": "nvidia/nemotron-example:free",
                "choices": [
                    {
                        "message": {
                            "content": [
                                {"type": "text", "text": "def greet():\\n"},
                                {"type": "text", "text": "    return 'hello'"},
                            ]
                        }
                    }
                ],
            }

    class FakeAsyncClient:
        def __init__(self, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, url, headers, json):
            calls["payload"] = json
            return FreeRouterResponse()

    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    service = OpenRouterGenerationService(api_key="server-secret")
    result = asyncio.run(
        service.generate(GenerationRequest(prompt="write greet", language="python"))
    )

    assert calls["payload"]["model"] == "openrouter/free"
    assert result.ai_model == "nvidia/nemotron-example:free"
    assert result.source_code == "def greet():\\n    return 'hello'"
