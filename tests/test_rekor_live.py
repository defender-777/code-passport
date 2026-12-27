"""Opt-in live test for the public Sigstore Rekor service.

Run explicitly with RUN_LIVE_REKOR=1 and an independently trusted
REKOR_PUBLIC_KEY/REKOR_ORIGIN configuration. This test appends one synthetic
(non-user, non-source-code) DSSE entry to the public, append-only log.
"""

from __future__ import annotations

import base64
import hashlib
import os

import httpx
import pytest
from cryptography.hazmat.primitives import serialization

from crypto.dsse import sign_envelope
from crypto.intoto import build_statement
from crypto.keys import generate_keypair, load_private_key
from crypto.rekor import RekorClient, entry_binds_envelope
from crypto.rekor_proof import rekor_public_key_fingerprint, verify_rekor_inclusion

_TUF_REKOR_KEY_ID = "wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0="


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_REKOR") != "1",
    reason="set RUN_LIVE_REKOR=1 to append one synthetic entry to public Rekor",
)
def test_live_public_rekor_submission_retrieval_and_inclusion():
    base_url = os.getenv("REKOR_URL", "https://rekor.sigstore.dev").rstrip("/")
    expected_origin = os.getenv("REKOR_ORIGIN", "rekor.sigstore.dev")
    trusted_pem = os.getenv("REKOR_PUBLIC_KEY")
    assert trusted_pem, "REKOR_PUBLIC_KEY must be independently trusted and configured"

    configured_key = serialization.load_pem_public_key(trusted_pem.encode())
    identity = rekor_public_key_fingerprint(trusted_pem)
    assert identity["key_id"] == _TUF_REKOR_KEY_ID
    response = httpx.get(f"{base_url}/api/v1/log/publicKey", timeout=30)
    response.raise_for_status()
    endpoint_key = serialization.load_pem_public_key(response.content)
    endpoint_der = endpoint_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    configured_der = configured_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    assert endpoint_der == configured_der

    synthetic_payload = (
        b"Code Passport live Rekor integration test: synthetic payload v1"
    )
    pair = generate_keypair()
    statement = build_statement(
        artifact_name="synthetic-rekor-integration-test",
        content_hash=hashlib.sha256(synthetic_payload).hexdigest(),
        authorship_type="HUMAN_ONLY",
        human_author=None,
        ai_model=None,
        prompt_hash=None,
        approval={"required": True, "approved": True, "status": "APPROVED"},
        risk={"level": "LOW"},
    )
    envelope = sign_envelope(statement, load_private_key(pair["private_key_pem"]))
    client = RekorClient(base_url=base_url, enabled=True, timeout=30)

    submission = client.submit_attestation(envelope, pair["public_key_pem"])
    assert submission.get("ok") is True, submission

    # This is a separate request to the UUID endpoint; POST response data is not
    # used as a fallback for inclusion or proof verification.
    fetched = client.get_entry(submission["uuid"])
    assert fetched.get("ok") is True, fetched
    assert fetched["uuid"] == submission["uuid"]
    binding = entry_binds_envelope(fetched["body"], envelope)
    assert binding["bound"] is True, binding

    raw = fetched["raw"]
    inclusion = (raw.get("verification") or {}).get("inclusionProof")
    assert isinstance(inclusion, dict), "independent GET did not return inclusionProof"
    encoded_body = raw.get("body")
    assert isinstance(encoded_body, str)
    result = verify_rekor_inclusion(
        canonicalized_entry=base64.b64decode(encoded_body, validate=True),
        inclusion_proof=inclusion,
        trusted_log_public_key_pem=trusted_pem,
        expected_origin=expected_origin,
    )
    assert result["valid"] is True, result
    # Rekor v1 returns a global log index in the record and a shard-local index
    # in the proof; the latter is what is committed by this checkpoint.
    assert result["log_index"] == inclusion["logIndex"]
