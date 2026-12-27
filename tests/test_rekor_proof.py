"""Cryptographic regression tests for Rekor checkpoint and inclusion proofs."""

import base64
import hashlib

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crypto.rekor_proof import (
    RekorProofError,
    verify_rekor_inclusion,
    verify_signed_checkpoint,
)


def _fixture():
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    public_pem = public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    der_public = public.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    entry = b'{"kind":"dsse","spec":{}}'
    root = hashlib.sha256(b"\x00" + entry).digest()
    origin = "rekor.example.test"
    note = f"{origin}\n1\n{base64.b64encode(root).decode()}\n"
    signature = hashlib.sha256(der_public).digest()[:4] + private.sign(note.encode())
    checkpoint = (
        note + "\n— " + origin + " " + base64.b64encode(signature).decode() + "\n"
    )
    proof = {
        "logIndex": 0,
        "treeSize": 1,
        "rootHash": root.hex(),
        "hashes": [],
        "checkpoint": checkpoint,
    }
    return public_pem, entry, proof


def test_valid_checkpoint_and_single_leaf_inclusion():
    public, entry, proof = _fixture()
    result = verify_rekor_inclusion(
        canonicalized_entry=entry,
        inclusion_proof=proof,
        trusted_log_public_key_pem=public,
        expected_origin="rekor.example.test",
    )
    assert result["valid"] is True
    assert result["tree_size"] == 1


def test_rejects_corrupted_merkle_leaf():
    public, entry, proof = _fixture()
    with pytest.raises(RekorProofError):
        verify_rekor_inclusion(
            canonicalized_entry=entry + b"tampered",
            inclusion_proof=proof,
            trusted_log_public_key_pem=public,
        )


def test_rejects_invalid_checkpoint_signature():
    public, _entry, proof = _fixture()
    proof["checkpoint"] = proof["checkpoint"].replace(
        "rekor.example.test", "attacker.test", 1
    )
    with pytest.raises(RekorProofError):
        verify_signed_checkpoint(proof["checkpoint"], trusted_log_public_key_pem=public)


def test_rejects_checkpoint_signed_by_wrong_key():
    _public, _entry, proof = _fixture()
    wrong = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    with pytest.raises(RekorProofError):
        verify_signed_checkpoint(proof["checkpoint"], trusted_log_public_key_pem=wrong)


def test_accepts_ecdsa_sigstore_checkpoint_key():
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key()
    der_public = public.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    entry = b"canonical-entry"
    root = hashlib.sha256(b"\x00" + entry).digest()
    origin = "rekor.example.test"
    note = f"{origin}\n1\n{base64.b64encode(root).decode()}\n"
    signature = hashlib.sha256(der_public).digest()[:4] + private.sign(
        note.encode(), ec.ECDSA(hashes.SHA256())
    )
    checkpoint = (
        note + "\n— " + origin + " " + base64.b64encode(signature).decode() + "\n"
    )
    public_pem = public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    result = verify_signed_checkpoint(checkpoint, trusted_log_public_key_pem=public_pem)
    assert result["valid"] is True


@pytest.mark.parametrize(
    "tamper",
    ["origin", "signature", "tree_size", "root_hash", "log_index", "proof_hash"],
)
def test_rejects_tampered_checkpoint_or_inclusion_metadata(tamper):
    public, entry, proof = _fixture()
    changed = dict(proof)
    if tamper == "origin":
        with pytest.raises(RekorProofError):
            verify_rekor_inclusion(
                canonicalized_entry=entry,
                inclusion_proof=changed,
                trusted_log_public_key_pem=public,
                expected_origin="attacker.example.test",
            )
        return
    if tamper == "signature":
        changed["checkpoint"] = changed["checkpoint"].replace(
            "— rekor.example.test", "— attacker.example.test"
        )
    elif tamper == "tree_size":
        changed["treeSize"] = 2
    elif tamper == "root_hash":
        changed["rootHash"] = "00" * 32
    elif tamper == "log_index":
        changed["logIndex"] = 1
    else:
        changed["hashes"] = ["00" * 32]
    with pytest.raises(RekorProofError):
        verify_rekor_inclusion(
            canonicalized_entry=entry,
            inclusion_proof=changed,
            trusted_log_public_key_pem=public,
            expected_origin="rekor.example.test",
        )
