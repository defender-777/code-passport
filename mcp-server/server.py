"""FastMCP server exposing Code Passport tools.

Run locally:
    python mcp-server/server.py            # stdio transport (default for MCP clients)
    python mcp-server/server.py --transport sse --port 8765

Each tool is independently callable and backed by the reusable service
functions in agent/passport_service.py.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

# Allow running as `python mcp-server/server.py` from the repository root.
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastmcp import FastMCP  # noqa: E402

from agent import passport_service as service  # noqa: E402

mcp = FastMCP(
    "code-passport",
    instructions=(
        "Code Passport AI provenance and cryptographic attestation tools: "
        "analyze source code risk, generate code, hash artifacts, create "
        "in-toto/DSSE attestations, verify signatures and publish to Rekor."
    ),
)


@mcp.tool()
def analyze_code(
    code: str,
    artifact_name: str = "artifact",
    authorship_scenario: str = "HUMAN_ONLY",
    artifact_metadata: dict[str, Any] | None = None,
    model_metadata: dict[str, Any] | None = None,
    generation_events: list[dict[str, Any]] | None = None,
    filename: str | None = None,
    use_llm: bool = False,
) -> dict[str, Any]:
    """Analyze source code for security risk and decide if human approval is required.

    authorship_scenario is one of HUMAN_ONLY, AI_ASSISTED, AI_AUTONOMOUS and is
    the declared basis of authorship (never inferred from code style). Returns
    structured JSON with risk level LOW/MEDIUM/HIGH, findings, approval decision
    and model metadata.
    """
    metadata = dict(artifact_metadata or {})
    metadata.setdefault("name", artifact_name)
    return service.analyze_code(
        code,
        artifact_metadata=metadata,
        authorship_scenario=authorship_scenario,
        model_metadata=model_metadata,
        generation_events=generation_events,
        filename=filename,
        use_llm=use_llm,
    )


@mcp.tool()
def generate_code(
    prompt: str,
    language: str = "python",
    model: str | None = None,
    system_prompt: str | None = None,
    temperature: float = 0.2,
    max_tokens: int | None = 2048,
) -> dict[str, Any]:
    """Generate source code with OpenRouter using a configurable model.

    The model can be selected per call or via OPENROUTER_MODEL. Returns the
    generated code, model name, token usage metadata and prompt used.
    """
    return service.generate_code(
        prompt,
        language=language,
        model=model,
        system_prompt=system_prompt,
        temperature=temperature,
        max_tokens=max_tokens,
    )


@mcp.tool()
def calculate_hash(
    content: str,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Calculate SHA-256 content hash and optional metadata hash."""
    return service.calculate_hash(content, metadata=metadata)


@mcp.tool()
def sign_attestation(
    statement: dict[str, Any],
    private_key_pem: str | None = None,
) -> dict[str, Any]:
    """Wrap a valid in-toto Statement v1 in a DSSE envelope and sign it with Ed25519.

    The private key is loaded from configuration (PASSPORT_PRIVATE_KEY or
    PASSPORT_PRIVATE_KEY_PATH) unless supplied explicitly; it is never returned.
    """
    return service.sign_attestation(statement, private_key_pem=private_key_pem)


@mcp.tool()
def verify_attestation(
    envelope: dict[str, Any],
    public_key_pem: str | None = None,
    verify_statement: bool = True,
) -> dict[str, Any]:
    """Verify a DSSE envelope signature with Ed25519 and validate its in-toto Statement."""
    return service.verify_attestation(
        envelope,
        public_key_pem=public_key_pem,
        verify_statement=verify_statement,
    )


@mcp.tool()
def create_passport_data(
    code: str,
    artifact_name: str,
    authorship_scenario: str = "HUMAN_ONLY",
    human_author: str | None = None,
    artifact_metadata: dict[str, Any] | None = None,
    model_metadata: dict[str, Any] | None = None,
    prompt: str | None = None,
    prompt_hash: str | None = None,
    generation_events: list[dict[str, Any]] | None = None,
    filename: str | None = None,
    use_llm: bool = False,
    approval: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create complete Code Passport data for an artifact.

    Returns SHA-256 hashes, risk analysis, approval information and an
    unsigned in-toto Statement v1 that can be passed to sign_attestation.
    """
    return service.create_passport_data(
        code,
        artifact_name=artifact_name,
        authorship_scenario=authorship_scenario,
        human_author=human_author,
        artifact_metadata=artifact_metadata,
        model_metadata=model_metadata,
        prompt=prompt,
        prompt_hash=prompt_hash,
        generation_events=generation_events,
        filename=filename,
        use_llm=use_llm,
        approval=approval,
    )


@mcp.tool()
def publish_to_rekor(
    envelope: dict[str, Any],
    public_key_pem: str | None = None,
    rekor_url: str | None = None,
) -> dict[str, Any]:
    """Publish a signed DSSE attestation to the Sigstore Rekor transparency log.

    The endpoint defaults to REKOR_URL (https://rekor.sigstore.dev). Returns the
    log entry UUID, log index and integrated time, or a structured error if
    Rekor is unavailable.
    """
    return service.publish_to_rekor(
        envelope,
        public_key_pem=public_key_pem,
        rekor_url=rekor_url,
    )


TOOL_NAMES = [
    "analyze_code",
    "generate_code",
    "calculate_hash",
    "sign_attestation",
    "verify_attestation",
    "create_passport_data",
    "publish_to_rekor",
]


def get_tool_names() -> list[str]:
    """Names of the seven MCP tools exposed by this server."""
    return list(TOOL_NAMES)


def run() -> None:
    transport = os.getenv("MCP_TRANSPORT", "stdio")
    if transport == "stdio":
        mcp.run()
    else:
        port = int(os.getenv("MCP_PORT", "8765"))
        mcp.run(transport=transport, host=os.getenv("MCP_HOST", "127.0.0.1"), port=port)


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--transport" in args:
        os.environ["MCP_TRANSPORT"] = args[args.index("--transport") + 1]
    if "--port" in args:
        os.environ["MCP_PORT"] = args[args.index("--port") + 1]
    run()
