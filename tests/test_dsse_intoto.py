"""in-toto Statement v1 and DSSE envelope tests."""

import base64
import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crypto.dsse import (
    DSSE_PAYLOAD_TYPE,
    DSSEError,
    decode_payload,
    pae,
    sign_envelope,
    verify_envelope,
)
from crypto.intoto import (
    PREDICATE_TYPE,
    STATEMENT_TYPE,
    StatementError,
    build_statement,
    validate_statement,
)
from crypto.keys import generate_keypair, load_private_key, load_public_key


def make_statement(**overrides):
    kwargs = dict(
        artifact_name="example.py",
        content_hash="a" * 64,
        authorship_type="AI_ASSISTED",
        human_author="Gagan R",
        ai_model={"model": "openai/gpt-4o-mini", "provider": "openai"},
        prompt_hash="b" * 64,
        approval={"required": True, "approved": False, "approver": None},
        risk={"level": "LOW", "score": 0, "findings": []},
        timestamp="2026-01-01T00:00:00Z",
    )
    kwargs.update(overrides)
    return build_statement(**kwargs)


def test_pae_spec_example():
    assert pae("http://example.com/HelloWorld", b"hello world") == (
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    )


def test_statement_shape_follows_in_toto_v1():
    statement = make_statement()
    assert statement["_type"] == STATEMENT_TYPE
    assert statement["predicateType"] == PREDICATE_TYPE
    assert statement["subject"] == [
        {"name": "example.py", "digest": {"sha256": "a" * 64}}
    ]
    predicate = statement["predicate"]
    for field in (
        "artifactId",
        "contentHash",
        "authorship",
        "aiModel",
        "promptHash",
        "approval",
        "risk",
        "timestamp",
    ):
        assert field in predicate
    assert predicate["authorship"]["type"] == "AI_ASSISTED"
    assert predicate["authorship"]["humanAuthor"] == "Gagan R"
    assert predicate["authorship"]["declared"] is True
    assert "not inferred from code style" in predicate["authorship"]["note"]
    validate_statement(statement)


def test_inconclusive_statement_records_uncertainty_without_authorship_claims():
    statement = make_statement(
        authorship_type="INCONCLUSIVE",
        human_author="client asserted author",
        ai_model=None,
    )
    authorship = statement["predicate"]["authorship"]
    assert authorship["type"] == "INCONCLUSIVE"
    assert authorship["declared"] is False
    assert authorship["humanAuthor"] is None
    assert authorship["basis"] == "no_server_verified_origin_evidence"
    assert statement["predicate"]["aiModel"]["used"] is None
    validate_statement(statement)


def test_statement_rejects_mismatched_content_hash():
    statement = make_statement()
    statement["predicate"]["contentHash"]["value"] = "c" * 64
    with pytest.raises(StatementError):
        validate_statement(statement)


def test_statement_rejects_bad_type_or_scenario():
    with pytest.raises(StatementError):
        make_statement(authorship_type="ROBOT")
    statement = make_statement()
    statement["_type"] = "https://in-toto.io/Statement/v0.1"
    with pytest.raises(StatementError):
        validate_statement(statement)
    with pytest.raises(StatementError):
        make_statement(content_hash="")


def test_dsse_sign_and_verify():
    pair = generate_keypair()
    private_key = load_private_key(pair["private_key_pem"])
    public_key = load_public_key(pair["public_key_pem"])
    statement = make_statement()
    envelope = sign_envelope(statement, private_key)
    assert envelope["payloadType"] == DSSE_PAYLOAD_TYPE
    assert len(envelope["signatures"]) == 1
    assert envelope["signatures"][0]["keyid"] == pair["key_id"]
    payload = json.loads(base64.b64decode(envelope["payload"]))
    assert payload == statement

    result = verify_envelope(envelope, public_key)
    assert result["valid"] is True
    assert result["statement"] == statement


def test_dsse_detects_tampering_and_wrong_key():
    pair = generate_keypair()
    other = generate_keypair()
    private_key = load_private_key(pair["private_key_pem"])
    public_key = load_public_key(pair["public_key_pem"])
    envelope = sign_envelope(make_statement(), private_key)

    tampered = copy.deepcopy(envelope)
    decoded = json.loads(decode_payload(tampered))
    decoded["predicate"]["risk"]["level"] = "HIGH"
    tampered["payload"] = base64.b64encode(
        json.dumps(decoded, sort_keys=True, separators=(",", ":")).encode()
    ).decode()
    result = verify_envelope(tampered, public_key)
    assert result["valid"] is False

    wrong_key = verify_envelope(envelope, load_public_key(other["public_key_pem"]))
    assert wrong_key["valid"] is False

    assert verify_envelope(envelope, public_key, strict=True)["valid"] is True
    with pytest.raises(DSSEError):
        verify_envelope(tampered, public_key, strict=True)


def test_dsse_malformed_envelopes():
    pair = generate_keypair()
    public_key = load_public_key(pair["public_key_pem"])
    assert verify_envelope({"payload": "abc"}, public_key)["valid"] is False
    assert (
        verify_envelope(
            {
                "payloadType": DSSE_PAYLOAD_TYPE,
                "payload": "!!!",
                "signatures": [{"sig": "x"}],
            },
            public_key,
        )["valid"]
        is False
    )
    assert (
        verify_envelope(
            {"payloadType": DSSE_PAYLOAD_TYPE, "payload": "", "signatures": []},
            public_key,
        )["valid"]
        is False
    )
