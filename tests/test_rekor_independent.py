"""Tests that Rekor inclusion is verified only after an independent retrieval."""

from __future__ import annotations

import base64
import hashlib
import json

import httpx
import pytest

from crypto.dsse import sign_envelope
from crypto.intoto import build_statement
from crypto.keys import generate_keypair, load_private_key
from crypto.rekor import RekorClient
from crypto.rekor_proof import verify_rekor_inclusion


def _signed_statement():
    pair = generate_keypair()
    private_key = load_private_key(pair["private_key_pem"])
    statement = build_statement(
        artifact_name="app.py",
        content_hash="d" * 64,
        authorship_type="HUMAN_ONLY",
        human_author=None,
        ai_model=None,
        prompt_hash=None,
        approval={"required": True, "approved": True, "status": "APPROVED"},
        risk={"level": "LOW"},
    )
    envelope = sign_envelope(statement, private_key)
    return pair, envelope


def _checkpoint_signature(key_private, origin: str, root: bytes) -> str:
    note = f"{origin}\n1\n{base64.b64encode(root).decode()}\n"
    from cryptography.hazmat.primitives import serialization

    der = key_private.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    sig = hashlib.sha256(der).digest()[:4] + key_private.sign(note.encode())
    return note + "\n— " + origin + " " + base64.b64encode(sig).decode() + "\n"


def _inclusion_entry(envelope, log_private, origin="rekor.test"):
    payload = base64.b64decode(envelope["payload"])
    entry = json.dumps(
        {
            "kind": "dsse",
            "apiVersion": "0.0.1",
            "spec": {
                "payloadHash": {
                    "algorithm": "sha256",
                    "value": hashlib.sha256(payload).hexdigest(),
                },
                "signatures": [{"signature": envelope["signatures"][0]["sig"]}],
            },
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    root = hashlib.sha256(b"\x00" + entry).digest()
    return (
        entry,
        {
            "logIndex": 0,
            "treeSize": 1,
            "rootHash": root.hex(),
            "hashes": [],
            "checkpoint": _checkpoint_signature(log_private, origin, root),
        },
        hashlib.sha256(b"\x00" + entry).hexdigest(),
    )


def test_independent_retrieval_and_trusted_verification(tmp_path):
    """Submit, independently re-fetch, verify with out-of-band trusted key."""
    pair, envelope = _signed_statement()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    log_private = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization

    trusted_pem = (
        log_private.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    entry, proof, uuid_hex = _inclusion_entry(envelope, log_private)
    record = {
        uuid_hex: {
            "body": base64.b64encode(entry).decode(),
            "integratedTime": 1767225600,
            "logIndex": 0,
            "logID": "a" * 64,
            "verification": {"inclusionProof": proof},
        }
    }
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.method == "POST":
            return httpx.Response(201, json=record)
        if request.method == "GET":
            return httpx.Response(200, json=record)
        raise AssertionError("unexpected request")

    client = RekorClient(
        base_url="https://rekor.test",
        enabled=True,
        transport=httpx.MockTransport(handler),
    )
    submit = client.submit_attestation(envelope, pair["public_key_pem"])
    assert submit["ok"] is True
    fetched = client.get_entry(submit["uuid"])
    assert fetched["ok"] is True
    assert calls == [
        ("POST", "/api/v1/log/entries"),
        ("GET", f"/api/v1/log/entries/{submit['uuid']}"),
    ]
    assert fetched["uuid"] == submit["uuid"]
    verified = verify_rekor_inclusion(
        canonicalized_entry=entry,
        inclusion_proof=proof,
        trusted_log_public_key_pem=trusted_pem,
        expected_origin="rekor.test",
    )
    assert verified["valid"] is True
    # Independent retrieval returned the same log index and bound entry.
    assert fetched["log_index"] == 0
    assert fetched["integrated_time"] == 1767225600


def test_inclusion_rejected_when_checkpoint_key_is_untrusted(tmp_path):
    pair, envelope = _signed_statement()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    log_private = Ed25519PrivateKey.generate()
    other_private = Ed25519PrivateKey.generate()
    trusted_pem = (
        other_private.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    entry, proof, uuid_hex = _inclusion_entry(envelope, log_private)
    from crypto.rekor_proof import RekorProofError

    with pytest.raises(RekorProofError):
        verify_rekor_inclusion(
            canonicalized_entry=entry,
            inclusion_proof=proof,
            trusted_log_public_key_pem=trusted_pem,
        )


def test_invalid_merkle_proof_is_rejected():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from crypto.rekor_proof import RekorProofError

    log_private = Ed25519PrivateKey.generate()
    trusted_pem = (
        log_private.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    entry = b'{"kind":"intrusion"}'
    wrong_entry = b'{"kind":"other"}'
    root = hashlib.sha256(b"\x00" + entry).digest()
    proof = {
        "logIndex": 0,
        "treeSize": 1,
        "rootHash": root.hex(),
        "hashes": [],
        "checkpoint": _checkpoint_signature(log_private, "rekor.test", root),
    }
    with pytest.raises(RekorProofError):
        verify_rekor_inclusion(
            canonicalized_entry=wrong_entry,
            inclusion_proof=proof,
            trusted_log_public_key_pem=trusted_pem,
        )


def test_entry_mismatch_is_detected():
    pair, envelope = _signed_statement()
    _other_pair, other_envelope = _signed_statement()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    log_private = Ed25519PrivateKey.generate()
    entry, proof, uuid_hex = _inclusion_entry(other_envelope, log_private)
    record = {
        uuid_hex: {
            "body": base64.b64encode(entry).decode(),
            "integratedTime": 1767225600,
            "logIndex": 0,
            "logID": "a" * 64,
            "verification": {"inclusionProof": proof},
        }
    }
    client = RekorClient(
        base_url="https://rekor.test",
        enabled=True,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, json=record)
        ),
    )
    result = client.verify_entry(uuid_hex, envelope, pair["public_key_pem"])
    assert result["verified"] is False
    assert result["entry_binding"]["bound"] is False
