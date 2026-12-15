"""Reusable service interfaces for Code Passport.

All functions accept and return JSON-compatible dictionaries so they can be
called directly from FastAPI route handlers or wrapped by MCP tools, with no
coupling to any backend framework or internal models.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crypto import dsse, hashing, intoto, keys as crypto_keys, rekor
from crypto.keys import KeyConfigError
from agent.config import Settings, get_settings
from agent.openrouter import OpenRouterClient, OpenRouterError
from agent.provenance import ApprovalPolicy, ProvenanceOfficer, utc_now_iso


# ---------------------------------------------------------------------------
# Key management helpers
# ---------------------------------------------------------------------------

def ensure_keypair(settings: Settings | None = None) -> dict[str, Any]:
    """Load the configured Ed25519 keypair, creating one if none exists.

    Returns public key info only; private key material is never returned.
    """
    settings = settings or get_settings()
    try:
        private_key = crypto_keys.load_private_key()
        source = "configured"
    except KeyConfigError:
        path = Path(settings.private_key_path)
        if path.exists():
            private_key = crypto_keys.load_private_key(path=path)
            source = "file"
        elif settings.auto_generate_keys:
            crypto_keys.generate_and_save_keypair(
                settings.private_key_path, settings.public_key_path
            )
            private_key = crypto_keys.load_private_key(path=settings.private_key_path)
            source = "generated"
        else:
            raise
    info = crypto_keys.public_key_info(private_key.public_key())
    info["source"] = source
    return info


def _load_signing_key(private_key_pem: str | None, settings: Settings | None) -> Ed25519PrivateKey:
    if private_key_pem:
        return crypto_keys.load_private_key(private_key=private_key_pem)
    settings = settings or get_settings()
    try:
        return crypto_keys.load_private_key()
    except KeyConfigError:
        path = Path(settings.private_key_path)
        if path.exists():
            return crypto_keys.load_private_key(path=path)
        if settings.auto_generate_keys:
            crypto_keys.generate_and_save_keypair(
                settings.private_key_path, settings.public_key_path
            )
            return crypto_keys.load_private_key(path=settings.private_key_path)
        raise


def _load_verification_key(public_key_pem: str | None, settings: Settings | None):
    if public_key_pem:
        return crypto_keys.load_public_key(public_key=public_key_pem)
    settings = settings or get_settings()
    try:
        return crypto_keys.load_public_key()
    except KeyConfigError:
        path = Path(settings.public_key_path)
        if path.exists():
            return crypto_keys.load_public_key(path=path)
        # Fall back to deriving from the configured private key.
        return _load_signing_key(None, settings).public_key()


def get_public_key_info(settings: Settings | None = None) -> dict[str, Any]:
    """Return public key info for the configured identity (no private key)."""
    return ensure_keypair(settings)


# ---------------------------------------------------------------------------
# Service functions
# ---------------------------------------------------------------------------

def calculate_hash(
    content: str | bytes,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute SHA-256 hashes for content and optional metadata."""
    result = hashing.compute_hashes(content, metadata)
    result["ok"] = True
    return result


def verify_hash(content: str | bytes, expected_hash: str) -> dict[str, Any]:
    """Verify content against an expected SHA-256 hash."""
    actual = hashing.hash_content(content)
    valid = hashing.verify_hash(content, expected_hash)
    return {
        "ok": True,
        "valid": valid,
        "tampered": not valid,
        "expected_hash": expected_hash.lower().removeprefix("sha256:"),
        "actual_hash": actual,
        "algorithm": "sha256",
    }


def analyze_code(
    code: str,
    *,
    artifact_metadata: dict[str, Any] | None = None,
    authorship_scenario: str = "HUMAN_ONLY",
    model_metadata: dict[str, Any] | None = None,
    generation_events: list[dict[str, Any]] | None = None,
    filename: str | None = None,
    use_llm: bool = False,
    policy: str | dict[str, Any] | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Run the AI Provenance Officer and return structured JSON."""
    officer = ProvenanceOfficer(
        settings=settings,
        policy=policy,
        openrouter=OpenRouterClient(
            api_key=(settings or get_settings()).openrouter_api_key,
            model=(settings or get_settings()).openrouter_model,
        )
        if use_llm
        else None,
    )
    return officer.analyze_code(
        code,
        artifact_metadata=artifact_metadata,
        authorship_scenario=authorship_scenario,
        model_metadata=model_metadata,
        generation_events=generation_events,
        filename=filename,
        use_llm=use_llm,
    )


def generate_code(
    prompt: str,
    *,
    language: str = "python",
    model: str | None = None,
    system_prompt: str | None = None,
    temperature: float = 0.2,
    max_tokens: int | None = 2048,
    settings: Settings | None = None,
    client: OpenRouterClient | None = None,
) -> dict[str, Any]:
    """Generate code through OpenRouter and return a structured result."""
    settings = settings or get_settings()
    openrouter = client or OpenRouterClient(
        api_key=settings.openrouter_api_key,
        model=model or settings.openrouter_model,
        base_url=settings.openrouter_base_url,
        timeout=settings.openrouter_timeout,
        site_url=settings.openrouter_site_url,
        app_name=settings.openrouter_app_name,
    )
    try:
        return openrouter.generate_code(
            prompt,
            language=language,
            system_prompt=system_prompt,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
        )
    except OpenRouterError as exc:
        return exc.to_dict()


def create_passport_data(
    code: str,
    *,
    artifact_name: str,
    artifact_metadata: dict[str, Any] | None = None,
    authorship_scenario: str = "HUMAN_ONLY",
    human_author: str | None = None,
    model_metadata: dict[str, Any] | None = None,
    prompt: str | None = None,
    prompt_hash: str | None = None,
    generation_events: list[dict[str, Any]] | None = None,
    filename: str | None = None,
    use_llm: bool = False,
    policy: str | dict[str, Any] | None = None,
    approval: dict[str, Any] | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Assemble complete Code Passport data: hashes, risk analysis, approval and an unsigned in-toto Statement v1."""
    settings = settings or get_settings()
    metadata = dict(artifact_metadata or {})
    if human_author and "human_author" not in metadata:
        metadata["human_author"] = human_author

    analysis = analyze_code(
        code,
        artifact_metadata={
            **metadata,
            "name": artifact_name,
            **({"filename": filename} if filename else {}),
        },
        authorship_scenario=authorship_scenario,
        model_metadata=model_metadata,
        generation_events=generation_events,
        filename=filename,
        use_llm=use_llm,
        policy=policy,
        settings=settings,
    )

    content_hash = hashing.hash_content(code)
    metadata_hash = hashing.hash_metadata(metadata) if metadata else None
    resolved_prompt_hash = (
        intoto_hash(prompt) if prompt is not None else (prompt_hash or None)
    )
    if resolved_prompt_hash is None and model_metadata:
        resolved_prompt_hash = model_metadata.get("prompt_hash") or model_metadata.get(
            "promptHash"
        )

    resolved_approval = dict(analysis["approval"])
    if approval is not None:
        resolved_approval.update(
            {
                "required": approval.get("required", resolved_approval["required"]),
                "approved": approval.get("approved"),
                "approver": approval.get("approver"),
                "approved_at": approval.get("approved_at"),
                "notes": approval.get("notes"),
            }
        )
        if resolved_approval.get("approved") is True:
            resolved_approval["status"] = "APPROVED"
        elif resolved_approval.get("approved") is False:
            resolved_approval["status"] = "REJECTED"

    timestamp = analysis["timestamp"]
    statement = intoto.build_statement(
        artifact_name=artifact_name,
        content_hash=content_hash,
        authorship_type=analysis["authorship"]["scenario"],
        human_author=analysis["authorship"]["human_author"] or human_author,
        ai_model=analysis["model_metadata"],
        prompt_hash=resolved_prompt_hash,
        approval=resolved_approval,
        risk={
            "level": analysis["risk"]["level"],
            "score": analysis["risk"]["score"],
            "summary": analysis["risk"]["summary"],
            "findings": analysis["risk"]["findings"],
        },
        timestamp=timestamp,
        artifact_metadata=metadata or None,
        metadata_hash=metadata_hash,
        generation_events=generation_events or [],
    )

    return {
        "ok": True,
        "artifact": {
            "name": artifact_name,
            "filename": filename,
            "metadata": metadata,
            "metadata_hash": metadata_hash,
        },
        "hashes": {
            "algorithm": "sha256",
            "content_hash": content_hash,
            "metadata_hash": metadata_hash,
            "prompt_hash": resolved_prompt_hash,
        },
        "analysis": analysis,
        "statement": statement,
        "approval": resolved_approval,
    }


def intoto_hash(text: str) -> str:
    return hashing.hash_content(text)


def sign_attestation(
    statement: dict[str, Any],
    *,
    private_key_pem: str | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Validate an in-toto Statement and wrap it in a signed DSSE envelope."""
    try:
        intoto.validate_statement(statement)
    except intoto.StatementError as exc:
        return {"ok": False, "error": f"Invalid statement: {exc}", "code": "invalid_statement"}
    try:
        private_key = _load_signing_key(private_key_pem, settings)
    except KeyConfigError as exc:
        return {"ok": False, "error": str(exc), "code": "key_error"}
    envelope = dsse.sign_envelope(statement, private_key)
    info = crypto_keys.public_key_info(private_key.public_key())
    return {
        "ok": True,
        "envelope": envelope,
        "payloadType": envelope["payloadType"],
        "key_id": info["key_id"],
        "algorithm": info["algorithm"],
        "public_key_pem": info["public_key_pem"],
    }


def verify_attestation(
    envelope: dict[str, Any],
    *,
    public_key_pem: str | None = None,
    verify_statement: bool = True,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Verify a DSSE envelope signature and its embedded in-toto Statement."""
    try:
        public_key = _load_verification_key(public_key_pem, settings)
    except KeyConfigError as exc:
        return {"ok": False, "valid": False, "error": str(exc), "code": "key_error"}
    result = dsse.verify_envelope(envelope, public_key, verify_statement=verify_statement)
    info = crypto_keys.public_key_info(public_key)
    result = {"ok": True, "key_id": info["key_id"], **result}
    if result.get("valid"):
        statement = result.get("statement") or {}
        subject = (statement.get("subject") or [{}])[0]
        digest = (subject.get("digest") or {}).get("sha256")
        result["artifact_name"] = subject.get("name")
        result["content_hash"] = digest
        predicate = statement.get("predicate") or {}
        if isinstance(predicate.get("contentHash"), dict):
            result["content_hash_matches"] = (
                predicate["contentHash"].get("value") == digest
            )
    return result


def create_attestation(
    code: str,
    *,
    artifact_name: str,
    **kwargs: Any,
) -> dict[str, Any]:
    """Convenience end-to-end helper: create passport data and sign the statement."""
    settings: Settings | None = kwargs.pop("settings", None)
    private_key_pem: str | None = kwargs.pop("private_key_pem", None)
    passport = create_passport_data(
        code, artifact_name=artifact_name, settings=settings, **kwargs
    )
    signed = sign_attestation(
        passport["statement"],
        private_key_pem=private_key_pem,
        settings=settings,
    )
    if not signed.get("ok"):
        return {"ok": False, "error": signed.get("error"), "passport_data": passport}
    return {
        "ok": True,
        "passport_data": passport,
        "statement": passport["statement"],
        "envelope": signed["envelope"],
        "key_id": signed["key_id"],
        "algorithm": signed["algorithm"],
        "public_key_pem": signed["public_key_pem"],
    }


def publish_to_rekor(
    envelope: dict[str, Any],
    *,
    public_key_pem: str | None = None,
    rekor_url: str | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Submit a signed DSSE envelope to Rekor; returns structured result even if unavailable."""
    settings = settings or get_settings()
    if public_key_pem is None:
        try:
            public_key_pem = crypto_keys.public_key_pem(
                _load_verification_key(None, settings)
            )
        except KeyConfigError as exc:
            return {
                "ok": False,
                "rekor_available": True,
                "error": f"No public key available: {exc}",
                "code": "missing_public_key",
            }
    client = rekor.RekorClient(
        base_url=rekor_url or settings.rekor_url,
        timeout=settings.rekor_timeout,
        enabled=settings.rekor_enabled,
    )
    return client.submit_attestation(envelope, public_key_pem)


def verify_rekor_entry(
    uuid: str,
    envelope: dict[str, Any],
    *,
    public_key_pem: str | None = None,
    rekor_url: str | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Verify a published Rekor entry against a signed envelope."""
    settings = settings or get_settings()
    if public_key_pem is None:
        try:
            public_key_pem = crypto_keys.public_key_pem(
                _load_verification_key(None, settings)
            )
        except KeyConfigError as exc:
            return {
                "ok": False,
                "rekor_available": True,
                "error": f"No public key available: {exc}",
                "code": "missing_public_key",
            }
    client = rekor.RekorClient(
        base_url=rekor_url or settings.rekor_url,
        timeout=settings.rekor_timeout,
        enabled=settings.rekor_enabled,
    )
    return client.verify_entry(uuid, envelope, public_key_pem)


def retrieve_rekor_entry(
    uuid: str,
    *,
    rekor_url: str | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Retrieve a Rekor entry by UUID."""
    settings = settings or get_settings()
    client = rekor.RekorClient(
        base_url=rekor_url or settings.rekor_url,
        timeout=settings.rekor_timeout,
        enabled=settings.rekor_enabled,
    )
    return client.get_entry(uuid)


def to_json(result: dict[str, Any]) -> str:
    """Serialize a service result deterministically."""
    return json.dumps(result, sort_keys=True, indent=2)
