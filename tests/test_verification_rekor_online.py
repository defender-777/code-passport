"""Online Rekor transparency verification tests using mocked HTTP transport."""

from __future__ import annotations

import json

import httpx
import pytest

from _verification_helpers import (
    SAMPLE_CODE,
    install_env_keys,
    make_attestation,
    make_rekor_record,
)
from crypto.keys import generate_keypair
from verification import bundle as bundle_mod
from verification.report import FAIL, INCOMPLETE, INVALID, NOT_CHECKED, PASS, VALID
from verification.trust import TrustPolicy
from verification.validator import validate_bundle


def _online_fixture(tmp_path, monkeypatch, **record_kwargs):
    install_env_keys(monkeypatch)
    rekor_pair = generate_keypair()
    attestation = make_attestation()
    record = make_rekor_record(
        attestation["envelope"],
        attestation["public_key_pem"],
        checkpoint_keypair=rekor_pair,
        log_index=42,
        proof_log_index=0,
        **record_kwargs,
    )
    uuid = record["uuid"]
    result = bundle_mod.create_bundle_from_attestation(
        tmp_path / "bundle",
        attestation,
        SAMPLE_CODE,
        rekor_record=record,
        zip_path=tmp_path / "bundle.zip",
    )
    policy = TrustPolicy.from_dict(
        {
            "trusted_rekor_public_keys": [rekor_pair["public_key_pem"]],
            "trusted_rekor_origins": ["rekor.sigstore.dev"],
            "allowed_rekor_log_ids": ["c" * 64],
        }
    )
    return {
        "zip": tmp_path / "bundle.zip",
        "uuid": uuid,
        "record_result": record,
        "policy": policy,
        "rekor_pair": rekor_pair,
    }


def _mock_transport(record_result, *, status_code=200):
    record = record_result["raw"][record_result["uuid"]]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path.endswith(record_result["uuid"])
        return httpx.Response(status_code, json={record_result["uuid"]: record})

    return httpx.MockTransport(handler)


def test_online_rekor_verification_passes_with_mocked_service(tmp_path, monkeypatch):
    fx = _online_fixture(tmp_path, monkeypatch)
    report = validate_bundle(
        fx["zip"],
        mode="online",
        trust_policy=fx["policy"],
        transport=_mock_transport(fx["record_result"]),
    )
    assert report["status"] == VALID
    check = report["checks"]["rekor_inclusion"]
    assert check["status"] == PASS
    assert check["details"]["mode"] == "online"
    assert check["details"]["rekor_available"] is True
    assert check["details"]["checkpoint"]["verified"] is True


def test_online_rekor_unavailable_is_reported_honestly(tmp_path, monkeypatch):
    fx = _online_fixture(tmp_path, monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    report = validate_bundle(
        fx["zip"],
        mode="online",
        trust_policy=fx["policy"],
        transport=httpx.MockTransport(handler),
    )
    assert report["status"] == INCOMPLETE
    check = report["checks"]["rekor_inclusion"]
    assert check["status"] == NOT_CHECKED
    assert check["details"]["rekor_available"] is False
    assert check["details"]["evidence_present"] is True
    assert report["checks"]["dsse_signature"]["status"] == PASS


def test_online_rekor_entry_not_found_fails(tmp_path, monkeypatch):
    fx = _online_fixture(tmp_path, monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"message": "not found"})

    report = validate_bundle(
        fx["zip"],
        mode="online",
        trust_policy=fx["policy"],
        transport=httpx.MockTransport(handler),
    )
    assert report["status"] == INVALID
    assert report["checks"]["rekor_inclusion"]["status"] == FAIL
    assert report["checks"]["rekor_inclusion"]["error_code"] == "rekor_not_found"


def test_online_rekor_body_mismatch_with_bundle_fails(tmp_path, monkeypatch):
    fx = _online_fixture(tmp_path, monkeypatch)
    # the mocked service returns a different entry body than the bundle records
    other_record = json.loads(json.dumps(fx["record_result"]))
    uuid = fx["uuid"]
    import base64

    record = other_record["raw"][uuid]
    body = json.loads(base64.b64decode(record["body"]))
    body["spec"]["payloadHash"]["value"] = "0" * 64
    record["body"] = base64.b64encode(
        json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    ).decode()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={uuid: record})

    report = validate_bundle(
        fx["zip"],
        mode="online",
        trust_policy=fx["policy"],
        transport=httpx.MockTransport(handler),
    )
    assert report["status"] == INVALID
    assert report["checks"]["rekor_inclusion"]["status"] == FAIL
    assert report["checks"]["rekor_inclusion"]["error_code"] == "rekor_uuid_mismatch"


def test_online_requested_without_rekor_reference_is_incomplete(tmp_path, monkeypatch):
    install_env_keys(monkeypatch)
    attestation = make_attestation()
    bundle_mod.create_bundle_from_attestation(
        tmp_path / "bundle",
        attestation,
        SAMPLE_CODE,
        zip_path=tmp_path / "bundle.zip",
    )
    report = validate_bundle(tmp_path / "bundle.zip", mode="online")
    assert report["status"] == INCOMPLETE
    assert report["checks"]["rekor_inclusion"]["status"] == NOT_CHECKED
    assert report["checks"]["rekor_inclusion"]["details"]["evidence_present"] is False


def test_online_without_trusted_rekor_key_is_incomplete(tmp_path, monkeypatch):
    fx = _online_fixture(tmp_path, monkeypatch)
    report = validate_bundle(
        fx["zip"],
        mode="online",
        trust_policy=TrustPolicy(),
        transport=_mock_transport(fx["record_result"]),
    )
    assert report["status"] == INCOMPLETE
    check = report["checks"]["rekor_inclusion"]
    assert check["status"] == NOT_CHECKED
    assert report["checks"]["rekor_inclusion"]["details"]["rekor_available"] is True
