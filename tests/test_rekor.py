"""Rekor client tests using mocked HTTP transport."""

import base64
import hashlib
import json

import httpx

from crypto.dsse import sign_envelope
from crypto.intoto import build_statement
from crypto.keys import generate_keypair, load_private_key, load_public_key
from crypto.rekor import RekorClient


def build_signed_envelope():
    pair = generate_keypair()
    private_key = load_private_key(pair["private_key_pem"])
    statement = build_statement(
        artifact_name="app.py",
        content_hash="d" * 64,
        authorship_type="AI_ASSISTED",
        human_author="Gagan R",
        ai_model={"used": True, "model": "openai/gpt-4o-mini"},
        prompt_hash="e" * 64,
        approval={"required": False},
        risk={"level": "LOW"},
        timestamp="2026-01-01T00:00:00Z",
    )
    envelope = sign_envelope(statement, private_key)
    return pair, envelope


def entry_body_for(envelope):
    payload_bytes = base64.b64decode(envelope["payload"])
    return {
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "payloadHash": {
                "algorithm": "sha256",
                "value": hashlib.sha256(payload_bytes).hexdigest(),
            },
            "signatures": [{"signature": envelope["signatures"][0]["sig"]}],
        },
    }


def rekor_record(envelope):
    canonical_body = json.dumps(
        entry_body_for(envelope), separators=(",", ":"), sort_keys=True
    ).encode()
    body = base64.b64encode(canonical_body).decode()
    uuid = hashlib.sha256(b"\x00" + canonical_body).hexdigest()
    return {
        uuid: {
            "body": body,
            "integratedTime": 1767225600,
            "logIndex": 42,
            "logID": "a" * 64,
        }
    }


def test_submit_attestation_captures_entry_reference():
    pair, envelope = build_signed_envelope()
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            captured["url"] = str(request.url)
            captured["body"] = json.loads(request.content)
            return httpx.Response(201, json=rekor_record(envelope))
        raise AssertionError("unexpected request")

    client = RekorClient(
        base_url="https://rekor.test",
        transport=httpx.MockTransport(handler),
    )
    result = client.submit_attestation(envelope, pair["public_key_pem"])
    assert result["ok"] is True
    assert len(result["uuid"]) == 64
    assert result["log_index"] == 42
    assert result["integrated_time"] == 1767225600
    assert result["entry_url"].endswith(result["uuid"])
    assert captured["url"] == "https://rekor.test/api/v1/log/entries"
    assert captured["body"]["kind"] == "dsse"
    proposed = captured["body"]["spec"]["proposedContent"]
    assert json.loads(proposed["envelope"]) == envelope
    assert base64.b64decode(proposed["verifiers"][0]).decode() == pair["public_key_pem"]


def test_get_and_verify_entry():
    pair, envelope = build_signed_envelope()
    record = rekor_record(envelope)
    uuid = next(iter(record))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            assert request.url.path == f"/api/v1/log/entries/{uuid}"
            return httpx.Response(200, json=record)
        raise AssertionError("unexpected request")

    client = RekorClient(
        base_url="https://rekor.test",
        transport=httpx.MockTransport(handler),
    )
    fetched = client.get_entry(uuid)
    assert fetched["ok"] is True
    assert fetched["body"]["kind"] == "dsse"
    assert fetched["log_index"] == 42

    verified = client.verify_entry(uuid, envelope, pair["public_key_pem"])
    assert verified["ok"] is True
    assert verified["verified"] is True
    assert verified["signature_valid"] is True
    assert verified["hash_match"] is True
    assert verified["uuid"] == uuid


def test_verify_entry_detects_tampered_envelope():
    pair, envelope = build_signed_envelope()
    record = rekor_record(envelope)
    uuid = next(iter(record))

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=record)

    client = RekorClient(
        base_url="https://rekor.test", transport=httpx.MockTransport(handler)
    )
    tampered = json.loads(json.dumps(envelope))
    tampered["signatures"][0]["sig"] = base64.b64encode(b"\x00" * 64).decode()
    result = client.verify_entry(uuid, tampered, pair["public_key_pem"])
    assert result["verified"] is False
    assert result["signature_valid"] is False
    assert result["hash_match"] is True


def test_get_entry_rejects_incorrect_uuid_and_body_pairing():
    _pair, envelope = build_signed_envelope()
    record = rekor_record(envelope)
    actual_uuid, value = next(iter(record.items()))
    incorrect_uuid = "f" * 64
    client = RekorClient(
        base_url="https://rekor.test",
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, json={incorrect_uuid: value})
        ),
    )
    mismatched = client.get_entry(incorrect_uuid)
    assert mismatched["ok"] is False
    assert mismatched["code"] == "rekor_uuid_mismatch"
    assert mismatched["rekor_available"] is True

    wrong_key = RekorClient(
        base_url="https://rekor.test",
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, json={actual_uuid: value})
        ),
    )
    absent = wrong_key.get_entry(incorrect_uuid)
    assert absent["ok"] is False
    assert absent["code"] == "rekor_invalid_response"


def test_submission_rejects_server_errors_and_invalid_json():
    pair, envelope = build_signed_envelope()
    server_error = RekorClient(
        base_url="https://rekor.test",
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(500, json={"message": "unavailable"})
        ),
    )
    assert (
        server_error.submit_attestation(envelope, pair["public_key_pem"])["ok"] is False
    )

    invalid_json = RekorClient(
        base_url="https://rekor.test",
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(201, text="not JSON")
        ),
    )
    assert invalid_json.submit_attestation(envelope, pair["public_key_pem"])[
        "code"
    ] == ("rekor_invalid_response")


def test_unavailable_rekor_fails_gracefully():
    pair, envelope = build_signed_envelope()

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("rekor down")

    client = RekorClient(
        base_url="https://rekor.test", transport=httpx.MockTransport(handler)
    )
    result = client.submit_attestation(envelope, pair["public_key_pem"])
    assert result["ok"] is False
    assert result["rekor_available"] is False
    assert "rekor down" in result["error"]

    timeout_client = RekorClient(
        base_url="https://rekor.test",
        transport=httpx.MockTransport(
            lambda r: (_ for _ in ()).throw(httpx.ReadTimeout("slow"))
        ),
    )
    result = timeout_client.submit_attestation(envelope, pair["public_key_pem"])
    assert result["ok"] is False
    assert result["code"] == "rekor_timeout"


def test_rekor_http_errors_and_disabled():
    pair, envelope = build_signed_envelope()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"message": "invalid entry"})

    client = RekorClient(
        base_url="https://rekor.test", transport=httpx.MockTransport(handler)
    )
    result = client.submit_attestation(envelope, pair["public_key_pem"])
    assert result["ok"] is False
    assert result["code"] == "rekor_rejected"
    assert "invalid entry" in result["error"]

    not_found = RekorClient(
        base_url="https://rekor.test",
        transport=httpx.MockTransport(lambda r: httpx.Response(404, json={})),
    )
    assert not_found.get_entry("1" * 64)["code"] == "rekor_not_found"

    disabled = RekorClient(base_url="https://rekor.test", enabled=False)
    skipped = disabled.submit_attestation(envelope, pair["public_key_pem"])
    assert skipped["ok"] is False
    assert skipped["skipped"] is True
    assert skipped["code"] == "rekor_disabled"
