from __future__ import annotations

import base64
import hashlib
import json
from types import SimpleNamespace
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent import passport_service
from app.services.provenance import Ed25519RekorProvenanceService
from crypto.dsse import sign_envelope
from crypto.intoto import build_statement
from crypto.keys import generate_keypair, load_private_key


def _signed_attestation():
    pair = generate_keypair()
    statement = build_statement(
        artifact_name="synthetic-test",
        content_hash=hashlib.sha256(b"synthetic").hexdigest(),
        authorship_type="HUMAN_ONLY",
        human_author=None,
        ai_model=None,
        prompt_hash=None,
        approval={"required": True, "approved": True, "status": "APPROVED"},
        risk={"level": "LOW"},
    )
    envelope = sign_envelope(statement, load_private_key(pair["private_key_pem"]))
    return pair, statement, envelope


def _rekor_entry(envelope, log_key):
    payload = base64.b64decode(envelope["payload"])
    entry = json.dumps(
        {
            "apiVersion": "0.0.1",
            "kind": "dsse",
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
    origin = "rekor.test"
    note = f"{origin}\n1\n{base64.b64encode(root).decode()}\n"
    der = log_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    signature = hashlib.sha256(der).digest()[:4] + log_key.sign(note.encode())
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
    uuid = hashlib.sha256(b"\x00" + entry).hexdigest()
    return entry, proof, uuid


def _artifact():
    return SimpleNamespace(
        approval_status="approved",
        owner_id=uuid4(),
        authorship_type="human_only",
        source_code="synthetic source",
        passport_id="synthetic-test",
        human_author=None,
        ai_model=None,
        prompt_hash=None,
        language="text",
        id=uuid4(),
        generation_record_id=None,
    )


def test_backend_provenance_requires_independent_entry_binding_and_inclusion(
    monkeypatch,
):
    pair, statement, envelope = _signed_attestation()
    log_key = Ed25519PrivateKey.generate()
    log_pem = (
        log_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    entry, proof, uuid = _rekor_entry(envelope, log_key)
    calls = []

    class FakeRekorClient:
        def __init__(self, **kwargs):
            assert kwargs["enabled"] is True

        def submit_attestation(self, submitted_envelope, _public_key):
            assert submitted_envelope == envelope
            calls.append("POST")
            return {
                "ok": True,
                "uuid": uuid,
                "log_index": 42,
                "integrated_time": 1767225600,
                "log_id": hashlib.sha256(
                    log_key.public_key().public_bytes(
                        encoding=serialization.Encoding.DER,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                ).hexdigest(),
                "entry_url": f"https://rekor.test/api/v1/log/entries/{uuid}",
            }

        def get_entry(self, requested_uuid):
            calls.append("GET")
            return {
                "ok": True,
                "uuid": requested_uuid,
                "log_index": 42,
                "integrated_time": 1767225600,
                "log_id": "a" * 64,
                "body": json.loads(entry),
                "raw": {
                    "body": base64.b64encode(entry).decode(),
                    "logIndex": 42,
                    "integratedTime": 1767225600,
                    "logID": "a" * 64,
                    "verification": {"inclusionProof": proof},
                },
            }

    monkeypatch.setattr(
        passport_service,
        "create_attestation",
        lambda *_args, **_kw: {
            "ok": True,
            "envelope": envelope,
            "statement": statement,
            "public_key_pem": pair["public_key_pem"],
        },
    )
    monkeypatch.setattr("crypto.rekor.RekorClient", FakeRekorClient)
    service = Ed25519RekorProvenanceService(
        rekor_enabled=True,
        rekor_url="https://rekor.test",
        trusted_rekor_public_key=log_pem,
        rekor_origin="rekor.test",
    )

    result = __import__("asyncio").run(service.create_attestation(_artifact()))

    assert calls == ["POST", "GET"]
    assert result.rekor_status == "inclusion_verified"
    assert result.rekor_verified is True
    assert result.rekor_uuid == uuid
    assert result.rekor_log_index == 42
    assert result.rekor_inclusion_proof["logIndex"] == 0
    assert result.rekor_inclusion_proof["entry_binding"]["bound"] is True


def test_backend_provenance_does_not_accept_a_retrieved_entry_for_another_envelope(
    monkeypatch,
):
    pair, statement, envelope = _signed_attestation()
    _other_pair, _other_statement, other_envelope = _signed_attestation()
    log_key = Ed25519PrivateKey.generate()
    other_entry, proof, uuid = _rekor_entry(other_envelope, log_key)

    class FakeRekorClient:
        def __init__(self, **_kwargs):
            pass

        def submit_attestation(self, _submitted_envelope, _public_key):
            return {"ok": True, "uuid": uuid, "entry_url": "https://rekor.test/entry"}

        def get_entry(self, requested_uuid):
            return {
                "ok": True,
                "uuid": requested_uuid,
                "log_index": 0,
                "integrated_time": 1767225600,
                "log_id": "a" * 64,
                "body": json.loads(other_entry),
                "raw": {
                    "body": base64.b64encode(other_entry).decode(),
                    "logIndex": 0,
                    "integratedTime": 1767225600,
                    "logID": "a" * 64,
                    "verification": {"inclusionProof": proof},
                },
            }

    monkeypatch.setattr(
        passport_service,
        "create_attestation",
        lambda *_args, **_kw: {
            "ok": True,
            "envelope": envelope,
            "statement": statement,
            "public_key_pem": pair["public_key_pem"],
        },
    )
    monkeypatch.setattr("crypto.rekor.RekorClient", FakeRekorClient)
    service = Ed25519RekorProvenanceService(
        rekor_enabled=True,
        rekor_url="https://rekor.test",
        trusted_rekor_public_key="unused-until-binding-passes",
        rekor_origin="rekor.test",
    )

    result = __import__("asyncio").run(service.create_attestation(_artifact()))

    assert result.rekor_status == "entry_binding_failed"
    assert result.rekor_verified is False
    assert result.rekor_inclusion_proof["entry_binding"]["bound"] is False
