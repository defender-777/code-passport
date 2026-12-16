"""Offline Rekor v1 inclusion-proof verification.

Checkpoint verification uses an explicitly provisioned Ed25519 Rekor key.
Never obtain this trust anchor from the Rekor response being verified.
"""
from __future__ import annotations

import base64
import hashlib
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class RekorProofError(ValueError):
    """Raised when Rekor inclusion evidence is malformed or invalid."""


def _digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hash_node(left: bytes, right: bytes) -> bytes:
    return _digest(b"\x01" + left + right)


def _hash_leaf(data: bytes) -> bytes:
    return _digest(b"\x00" + data)


def verify_merkle_inclusion(
    *, leaf_hash: bytes, log_index: int, tree_size: int,
    hashes: list[str], expected_root_hash: str,
) -> bool:
    """Verify RFC 6962 inclusion path (hashes are hex, leaf_hash is raw SHA-256)."""
    if len(leaf_hash) != 32 or tree_size < 1 or not 0 <= log_index < tree_size:
        return False
    try:
        proof = [bytes.fromhex(item) for item in hashes]
        root = bytes.fromhex(expected_root_hash)
    except (TypeError, ValueError):
        return False
    if len(root) != 32 or any(len(item) != 32 for item in proof):
        return False

    fn = log_index
    sn = tree_size - 1
    value = leaf_hash
    for sibling in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            value = _hash_node(sibling, value)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            value = _hash_node(value, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and value == root


def verify_signed_checkpoint(
    checkpoint: str,
    *,
    trusted_log_public_key_pem: str | bytes,
    expected_origin: str | None = None,
) -> dict[str, Any]:
    """Verify a Rekor/Sigstore signed-note checkpoint with an out-of-band key.

    The checkpoint's first three lines are origin, tree size and base64 root.
    The signature line is a note signature. For the Ed25519 deployment profile
    used by Code Passport, the signature covers those three canonical lines.
    """
    try:
        lines = checkpoint.strip().splitlines()
        if len(lines) < 4:
            raise RekorProofError("checkpoint is incomplete")
        origin = lines[0].strip()
        size = int(lines[1].strip())
        root_b64 = lines[2].strip()
        root = base64.b64decode(root_b64, validate=True)
        if len(root) != 32 or size < 1:
            raise RekorProofError("checkpoint tree size or root hash is invalid")
        if expected_origin and origin != expected_origin:
            raise RekorProofError("checkpoint origin does not match trusted Rekor origin")
        signature_line = next(
            (line.strip() for line in lines[3:] if line.strip().startswith("- ")),
            None,
        )
        if signature_line is None:
            raise RekorProofError("checkpoint signature is missing")
        parts = signature_line.split()
        if len(parts) != 3 or parts[1] != origin:
            raise RekorProofError("checkpoint signature identity is malformed")
        signature = base64.b64decode(parts[2], validate=True)
        raw_key = (
            trusted_log_public_key_pem.encode()
            if isinstance(trusted_log_public_key_pem, str)
            else trusted_log_public_key_pem
        )
        key = serialization.load_pem_public_key(raw_key)
        if not isinstance(key, Ed25519PublicKey):
            raise RekorProofError("trusted Rekor checkpoint key must be Ed25519")
        signed_content = ("\n".join(lines[:3]) + "\n").encode()
        key.verify(signature, signed_content)
        return {
            "valid": True,
            "origin": origin,
            "tree_size": size,
            "root_hash": root.hex(),
        }
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise RekorProofError(f"checkpoint verification failed: {exc}") from exc


def verify_rekor_inclusion(
    *, canonicalized_entry: bytes, inclusion_proof: dict[str, Any],
    trusted_log_public_key_pem: str | bytes, expected_origin: str | None = None,
) -> dict[str, Any]:
    """Verify checkpoint signature and RFC6962 inclusion path for canonical entry."""
    if not isinstance(inclusion_proof, dict):
        raise RekorProofError("inclusion proof must be an object")
    checkpoint = verify_signed_checkpoint(
        inclusion_proof.get("checkpoint", ""),
        trusted_log_public_key_pem=trusted_log_public_key_pem,
        expected_origin=expected_origin,
    )
    index = inclusion_proof.get("logIndex")
    size = inclusion_proof.get("treeSize")
    root = inclusion_proof.get("rootHash")
    hashes = inclusion_proof.get("hashes")
    if index is None or size != checkpoint["tree_size"] or root != checkpoint["root_hash"]:
        raise RekorProofError("proof metadata does not match signed checkpoint")
    if not isinstance(hashes, list):
        raise RekorProofError("inclusion proof hashes must be a list")
    leaf = _hash_leaf(canonicalized_entry)
    if not verify_merkle_inclusion(
        leaf_hash=leaf, log_index=int(index), tree_size=int(size),
        hashes=hashes, expected_root_hash=str(root),
    ):
        raise RekorProofError("Merkle inclusion proof is invalid")
    return {"valid": True, "log_index": index, **checkpoint}
