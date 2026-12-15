"""OpenRouter client tests using mocked HTTP transport."""

import json

import httpx
import pytest

from agent.openrouter import OpenRouterClient, OpenRouterError, strip_code_fences


def make_client(handler, **kwargs):
    transport = httpx.MockTransport(handler)
    return OpenRouterClient(
        api_key="test-key",
        model="test/model-a",
        base_url="https://openrouter.test/api/v1",
        transport=transport,
        **kwargs,
    )


def test_generate_code_parses_fenced_response_and_usage():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "id": "gen-1",
                "model": "test/model-a",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "```python\ndef hi():\n    return 'hi'\n```",
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
            },
        )

    client = make_client(handler)
    result = client.generate_code("Write a hi function", language="python")
    assert result["ok"] is True
    assert result["code"] == "def hi():\n    return 'hi'\n"
    assert result["model"] == "test/model-a"
    assert result["usage"]["total_tokens"] == 20
    assert captured["url"] == "https://openrouter.test/api/v1/chat/completions"
    assert captured["auth"] == "Bearer test-key"
    assert captured["body"]["model"] == "test/model-a"
    assert captured["body"]["messages"][1]["content"] == "Write a hi function"


def test_model_can_be_swapped_per_call_and_via_setter():
    models = []

    def handler(request: httpx.Request) -> httpx.Response:
        models.append(json.loads(request.content)["model"])
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "x = 1"}, "finish_reason": "stop"}],
                "model": "test/model-b",
            },
        )

    client = make_client(handler)
    client.generate_code("prompt", model="test/model-b")
    client.set_model("test/model-c")
    client.generate_code("prompt")
    assert models == ["test/model-b", "test/model-c"]
    assert client.model == "test/model-c"


def test_missing_api_key_returns_structured_error(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    client = OpenRouterClient(api_key="")
    assert client.is_configured() is False
    with pytest.raises(OpenRouterError) as excinfo:
        client.chat([{"role": "user", "content": "hi"}])
    assert excinfo.value.code == "missing_api_key"
    assert excinfo.value.to_dict()["code"] == "missing_api_key"


def test_http_error_is_structured():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"message": "Invalid API key"}})

    client = make_client(handler)
    with pytest.raises(OpenRouterError) as excinfo:
        client.chat([{"role": "user", "content": "hi"}])
    assert excinfo.value.status_code == 401
    assert "Invalid API key" in excinfo.value.message
    assert excinfo.value.code == "api_error"


def test_timeout_and_network_errors_are_structured():
    def timeout_handler(request):
        raise httpx.ReadTimeout("slow")

    with pytest.raises(OpenRouterError) as excinfo:
        make_client(timeout_handler).chat([{"role": "user", "content": "hi"}])
    assert excinfo.value.code == "timeout"

    def down_handler(request):
        raise httpx.ConnectError("refused")

    with pytest.raises(OpenRouterError) as excinfo:
        make_client(down_handler).chat([{"role": "user", "content": "hi"}])
    assert excinfo.value.code == "network_error"


def test_invalid_response_shapes():
    def handler(request):
        return httpx.Response(200, json={"choices": []})

    with pytest.raises(OpenRouterError) as excinfo:
        make_client(handler).chat([{"role": "user", "content": "hi"}])
    assert excinfo.value.code == "invalid_response"

    with pytest.raises(OpenRouterError) as exc_exc:
        make_client(lambda r: httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})).chat([])
    assert exc_exc.value.code == "invalid_request"
    with pytest.raises(OpenRouterError):
        make_client(lambda r: httpx.Response(200, json={"x": 1})).generate_code("  ")


def test_strip_code_fences():
    assert strip_code_fences("```python\nprint(1)\n```") == "print(1)\n"
    assert strip_code_fences("print(1)") == "print(1)"
