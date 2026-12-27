"""Offline verification of Rekor v1 inclusion proofs and signed checkpoints."""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa


class RekorProofError(ValueError):
    """Invalid or untrusted Rekor inclusion evidence."""


def rekor_public_key_fingerprint(public_key_pem: str | bytes) -> dict[str, str]:
    """Validate a supported Rekor public key and return its Sigstore key ID.

    Sigstore's TUF trusted-root ``logId.keyId`` is base64(SHA-256(DER SPKI));
    that fingerprint is also the four-byte key hint prefix in signed notes.
    """
    try:
        raw_key = (
            public_key_pem.encode("utf-8")
            if isinstance(public_key_pem, str)
            else public_key_pem
        )
        key = serialization.load_pem_public_key(raw_key)
    except (TypeError, ValueError) as exc:
        raise RekorProofError(f"invalid Rekor public-key PEM: {exc}") from exc
    if isinstance(key, ec.EllipticCurvePublicKey):
        if not isinstance(key.curve, ec.SECP256R1):
            raise RekorProofError("Rekor ECDSA public key must use P-256")
    elif not isinstance(key, (ed25519.Ed25519PublicKey, rsa.RSAPublicKey)):
        raise RekorProofError("unsupported Rekor public-key algorithm")
    der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.sha256(der).digest()
    return {
        "key_id": base64.b64encode(digest).decode("ascii"),
        "fingerprint_sha256": digest.hex(),
    }


def _leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_merkle_inclusion(
    *,
    leaf_hash: bytes,
    log_index: int,
    tree_size: int,
    hashes: list[str],
    expected_root_hash: str,
) -> bool:
    """Verify an RFC 6962 inclusion path; proof hashes are hex encoded."""
    if len(leaf_hash) != 32 or tree_size < 1 or not 0 <= log_index < tree_size:
        return False
    try:
        proof = [bytes.fromhex(item) for item in hashes]
        root = bytes.fromhex(expected_root_hash)
    except (TypeError, ValueError):
        return False
    if len(root) != 32 or any(len(item) != 32 for item in proof):
        return False
    fn, sn, value = log_index, tree_size - 1, leaf_hash
    for sibling in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            value = _node_hash(sibling, value)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            value = _node_hash(value, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and value == root


def _verify_note_signature(key: Any, signature: bytes, message: bytes) -> None:
    """Verify Sigstore signed-note signature using the trusted log key type."""
    if isinstance(key, ed25519.Ed25519PublicKey):
        key.verify(signature, message)
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    elif isinstance(key, rsa.RSAPublicKey):
        key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise RekorProofError("unsupported Rekor checkpoint public-key algorithm")


def verify_signed_checkpoint(
    checkpoint: str,
    *,
    trusted_log_public_key_pem: str | bytes,
    expected_origin: str | None = None,
) -> dict[str, Any]:
    """Verify Sigstore's signed-note checkpoint using an out-of-band Rekor key."""
    try:
        split = checkpoint.rfind("\n\n")
        if split < 0:
            raise RekorProofError("checkpoint signature separator is missing")
        note_text = checkpoint[: split + 1]
        signature_lines = checkpoint[split + 2 :].splitlines()
        lines = note_text.splitlines()
        if len(lines) < 3:
            raise RekorProofError("checkpoint body is incomplete")
        checkpoint_origin = lines[0].strip()
        origin = checkpoint_origin.split(" - ", 1)[0].strip()
        tree_size = int(lines[1].strip())
        root = base64.b64decode(lines[2].strip(), validate=True)
        if tree_size < 1 or len(root) != 32:
            raise RekorProofError("checkpoint tree size or root is invalid")
        if expected_origin and origin != expected_origin:
            raise RekorProofError("checkpoint origin mismatch")
        raw_key = (
            trusted_log_public_key_pem.encode()
            if isinstance(trusted_log_public_key_pem, str)
            else trusted_log_public_key_pem
        )
        key = serialization.load_pem_public_key(raw_key)
        der_key = key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        expected_key_hash = hashlib.sha256(der_key).digest()[:4]
        verified = False
        for line in signature_lines:
            if not line.startswith("— "):
                continue
            parts = line.split()
            if len(parts) != 3 or parts[1] != origin:
                continue
            blob = base64.b64decode(parts[2], validate=True)
            if len(blob) <= 4 or blob[:4] != expected_key_hash:
                continue
            _verify_note_signature(key, blob[4:], note_text.encode("utf-8"))
            verified = True
            break
        if not verified:
            raise RekorProofError("no checkpoint signature matched the trusted key")
        return {
            "valid": True,
            "origin": origin,
            "tree_size": tree_size,
            "root_hash": root.hex(),
        }
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise RekorProofError(f"checkpoint verification failed: {exc}") from exc


def verify_rekor_inclusion(
    *,
    canonicalized_entry: bytes,
    inclusion_proof: dict[str, Any],
    trusted_log_public_key_pem: str | bytes,
    expected_origin: str | None = None,
) -> dict[str, Any]:
    """Verify signed checkpoint and RFC 6962 inclusion path for canonical entry."""
    if not isinstance(inclusion_proof, dict):
        raise RekorProofError("inclusion proof must be an object")
    checkpoint = verify_signed_checkpoint(
        inclusion_proof.get("checkpoint", ""),
        trusted_log_public_key_pem=trusted_log_public_key_pem,
        expected_origin=expected_origin,
    )
    index, size = inclusion_proof.get("logIndex"), inclusion_proof.get("treeSize")
    root, hashes = inclusion_proof.get("rootHash"), inclusion_proof.get("hashes")
    if (
        isinstance(index, bool)
        or not isinstance(index, int)
        or isinstance(size, bool)
        or not isinstance(size, int)
        or size != checkpoint["tree_size"]
        or root != checkpoint["root_hash"]
        or not isinstance(hashes, list)
    ):
        raise RekorProofError("proof metadata does not match signed checkpoint")
    if not verify_merkle_inclusion(
        leaf_hash=_leaf_hash(canonicalized_entry),
        log_index=index,
        tree_size=size,
        hashes=hashes,
        expected_root_hash=root,
    ):
        raise RekorProofError("Merkle inclusion proof is invalid")
    return {"valid": True, "log_index": index, **checkpoint}
