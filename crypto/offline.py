"""Offline verification for portable Code Passport bundles.

The verifier performs no network requests. The public key must be supplied by
the caller from a trusted source; a key embedded in an untrusted bundle is
never treated as a trust anchor.
"""
from __future__ import annotations

import hashlib
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .dsse import verify_envelope
from .intoto import StatementError, validate_statement


def verify_offline_passport(
    bundle: dict[str, Any],
    *,
    trusted_public_key_pem: str | bytes,
    source_code: str | bytes | None = None,
) -> dict[str, Any]:
    """Verify a portable passport's DSSE signature and optional source bytes.

    trusted_public_key_pem is an explicit trust anchor. Rekor inclusion is
    deliberately not inferred here; this verifies the local signed statement
    and content digest without contacting any service.
    """
    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "signature_valid": False,
            "error": "bundle must be a JSON object",
        }

    envelope = bundle.get("dsse_envelope") or bundle.get("envelope")
    if not isinstance(envelope, dict):
        return {
            "valid": False,
            "signature_valid": False,
            "error": "bundle is missing a DSSE envelope",
        }

    try:
        raw_key = (
            trusted_public_key_pem.encode("utf-8")
            if isinstance(trusted_public_key_pem, str)
            else trusted_public_key_pem
        )
        public_key = serialization.load_pem_public_key(raw_key)
        if not isinstance(public_key, Ed25519PublicKey):
            raise ValueError("trusted key must be Ed25519")
    except (TypeError, ValueError) as exc:
        return {
            "valid": False,
            "signature_valid": False,
            "error": f"invalid trusted public key: {exc}",
        }

    signature_result = verify_envelope(envelope, public_key, verify_statement=True)
    if not signature_result.get("valid"):
        return {
            "valid": False,
            "signature_valid": False,
            "content_hash_valid": None,
            "error": signature_result.get(
                "error", "DSSE signature verification failed"
            ),
        }

    statement = signature_result.get("statement")
    try:
        validate_statement(statement)
    except (StatementError, TypeError) as exc:
        return {
            "valid": False,
            "signature_valid": True,
            "content_hash_valid": None,
            "error": f"invalid statement: {exc}",
        }

    subject = statement["subject"][0]
    expected_hash = subject["digest"]["sha256"]
    content_hash_valid: bool | None = None
    actual_hash: str | None = None
    if source_code is not None:
        source_bytes = (
            source_code.encode("utf-8") if isinstance(source_code, str) else source_code
        )
        actual_hash = hashlib.sha256(source_bytes).hexdigest()
        content_hash_valid = actual_hash == expected_hash

    valid = signature_result.get("valid") is True and content_hash_valid is not False
    return {
        "valid": valid,
        "signature_valid": True,
        "content_hash_valid": content_hash_valid,
        "content_hash": expected_hash,
        "actual_content_hash": actual_hash,
        "artifact_name": subject["name"],
        "signer_key_id": signature_result.get("signer_key_id"),
        "error": None
        if valid
        else "source content does not match the signed statement digest",
    }
