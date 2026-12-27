"""Offline verification for portable Code Passport bundles."""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .dsse import verify_envelope
from .intoto import StatementError, validate_statement
from .rekor_proof import RekorProofError, verify_rekor_inclusion


def verify_offline_passport(
    bundle: dict[str, Any],
    *,
    trusted_public_key_pem: str | bytes,
    source_code: str | bytes | None = None,
    trusted_rekor_public_key_pem: str | bytes | None = None,
    expected_rekor_origin: str | None = None,
) -> dict[str, Any]:
    """Verify DSSE, statement, optional source bytes and optional Rekor proof offline.

    Both signing keys are caller-supplied trust anchors. Keys embedded in a
    portable bundle are never promoted to trust anchors.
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
            trusted_public_key_pem.encode()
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
            "error": f"invalid statement: {exc}",
        }

    subject = statement["subject"][0]
    expected_hash = subject["digest"]["sha256"]
    actual_hash = None
    content_hash_valid = None
    if source_code is not None:
        source_bytes = (
            source_code.encode("utf-8") if isinstance(source_code, str) else source_code
        )
        actual_hash = hashlib.sha256(source_bytes).hexdigest()
        content_hash_valid = actual_hash == expected_hash

    rekor_valid = None
    rekor_result = None
    rekor = bundle.get("rekor") or {}
    proof = rekor.get("inclusion_proof") if isinstance(rekor, dict) else None
    rekor_status = rekor.get("status") if isinstance(rekor, dict) else None
    if isinstance(proof, dict) and isinstance(proof.get("status"), str):
        rekor_status = proof["status"]
    has_inclusion_bytes = isinstance(proof, dict) and isinstance(
        proof.get("canonicalized_entry_b64"), str
    )
    if has_inclusion_bytes and trusted_rekor_public_key_pem is not None:
        try:
            encoded_entry = proof.get("canonicalized_entry_b64")
            canonical_entry = base64.b64decode(encoded_entry, validate=True)
            expected_uuid = rekor.get("uuid")
            leaf_hash = hashlib.sha256(b"\x00" + canonical_entry).hexdigest()
            if expected_uuid and (
                len(str(expected_uuid)) not in {64, 80}
                or any(
                    char not in "0123456789abcdefABCDEF" for char in str(expected_uuid)
                )
                or not str(expected_uuid).lower().endswith(leaf_hash)
            ):
                raise RekorProofError(
                    "canonicalized entry leaf hash does not match Rekor UUID"
                )
            rekor_result = verify_rekor_inclusion(
                canonicalized_entry=canonical_entry,
                inclusion_proof=proof,
                trusted_log_public_key_pem=trusted_rekor_public_key_pem,
                expected_origin=expected_rekor_origin,
            )
            rekor_valid = True
        except (RekorProofError, ValueError, TypeError) as exc:
            rekor_valid = False
            rekor_result = {"valid": False, "error": str(exc)}
    elif has_inclusion_bytes:
        rekor_result = {
            "valid": None,
            "status": rekor_status,
            "error": "trusted Rekor checkpoint key not supplied",
        }
    elif isinstance(proof, dict) and proof.get("status"):
        rekor_result = {
            "valid": None,
            "status": rekor_status,
            "error": proof.get("verification_error"),
        }
    elif proof is not None:
        rekor_valid = False
        rekor_result = {
            "valid": False,
            "error": "Rekor inclusion evidence is malformed",
        }

    # Git binding evidence is part of the signed statement, so any tampering
    # with repository, commit, path, blob or digest already invalidates the
    # DSSE signature above. Offline verification additionally checks internal
    # consistency and keeps the three claims separate.
    git_binding = None
    git_binding_verified = None
    try:
        metadata = ((statement.get("predicate") or {}).get("artifactMetadata")) or {}
        candidate = metadata.get("git_binding")
        if isinstance(candidate, dict):
            git_binding = candidate
            if candidate.get("status") == "verified_commit_binding":
                digest = candidate.get("artifact_digest")
                git_binding_verified = digest == expected_hash
            else:
                git_binding_verified = False
    except (AttributeError, TypeError):
        git_binding_verified = None

    valid = content_hash_valid is not False and rekor_valid is not False
    return {
        "valid": valid,
        "signature_valid": True,
        "content_hash_valid": content_hash_valid,
        "rekor_inclusion_valid": rekor_valid,
        "rekor_status": rekor_status,
        "rekor_verification": rekor_result,
        "git_binding_status": (git_binding or {}).get("status"),
        "git_binding_verified": git_binding_verified,
        "content_hash": expected_hash,
        "actual_content_hash": actual_hash,
        "artifact_name": subject["name"],
        "signer_key_id": signature_result.get("signer_key_id"),
        "error": None if valid else "content or transparency proof verification failed",
    }
