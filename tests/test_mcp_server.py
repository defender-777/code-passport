"""FastMCP server tool registration and callability tests."""

import asyncio
import importlib.util
from pathlib import Path

from crypto.keys import generate_keypair

ROOT = Path(__file__).resolve().parent.parent


def load_server():
    spec = importlib.util.spec_from_file_location(
        "code_passport_mcp_server", ROOT / "mcp-server" / "server.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_seven_tools_registered_with_schemas():
    server = load_server()
    tools = asyncio.run(server.mcp.list_tools())
    names = {tool.name for tool in tools}
    expected = {
        "analyze_code",
        "generate_code",
        "calculate_hash",
        "sign_attestation",
        "verify_attestation",
        "create_passport_data",
        "publish_to_rekor",
    }
    assert names == expected
    for tool in tools:
        assert tool.description
        assert isinstance(tool.parameters, dict)
        assert "properties" in tool.parameters


def test_tools_individually_callable_end_to_end(monkeypatch):
    server = load_server()
    pair = generate_keypair()
    monkeypatch.setenv("PASSPORT_PRIVATE_KEY", pair["private_key_pem"])
    monkeypatch.setenv("PASSPORT_PUBLIC_KEY", pair["public_key_pem"])

    def call(name, args):
        result = asyncio.run(server.mcp.call_tool(name, args))
        assert result.is_error is False
        return result.structured_content

    hashed = call("calculate_hash", {"content": "print(1)", "metadata": {"name": "a.py"}})
    assert hashed["content_hash"] and hashed["metadata_hash"]

    analyzed = call(
        "analyze_code",
        {"code": "eval(user_input)\n", "artifact_name": "a.py", "authorship_scenario": "AI_ASSISTED"},
    )
    assert analyzed["risk"]["level"] == "HIGH"
    assert analyzed["approval"]["required"] is True

    generated = call("generate_code", {"prompt": "hi"})
    assert generated["ok"] is False and generated["code"] == "missing_api_key"

    passport = call(
        "create_passport_data",
        {
            "code": "def f():\n    return 1\n",
            "artifact_name": "f.py",
            "authorship_scenario": "HUMAN_ONLY",
        },
    )
    assert passport["ok"] is True

    signed = call("sign_attestation", {"statement": passport["statement"]})
    assert signed["ok"] is True and signed["envelope"]["payloadType"] == "application/vnd.in-toto+json"

    verified = call("verify_attestation", {"envelope": signed["envelope"]})
    assert verified["valid"] is True

    # Rekor publication with an unreachable endpoint must fail gracefully.
    published = call(
        "publish_to_rekor",
        {"envelope": signed["envelope"], "rekor_url": "http://127.0.0.1:9"},
    )
    assert published["ok"] is False
    assert published["rekor_available"] is False
