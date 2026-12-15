"""End-to-end service tests: local hashing, attestation, signing, verification."""

import json
import os
import stat

from agent import passport_service as service
from agent.config import Settings
from crypto.intoto import validate_statement
from crypto.keys import generate_keypair


def setup_env_keys(monkeypatch):
    pair = generate_keypair()
    monkeypatch.setenv("PASSPORT_PRIVATE_KEY", pair["private_key_pem"])
    monkeypatch.setenv("PASSPORT_PUBLIC_KEY", pair["public_key_pem"])
    return pair


SAMPLE = '''def greet(name: str) -> str:
    return f"Hello, {name}!"
'''


def test_end_to_end_local_attestation(monkeypatch):
    pair = setup_env_keys(monkeypatch)
    result = service.create_attestation(
        SAMPLE,
        artifact_name="greeting.py",
        authorship_scenario="AI_ASSISTED",
        human_author="Gagan R",
        model_metadata={"model": "openai/gpt-4o-mini", "provider": "openai"},
        prompt="Write a greeting function",
        generation_events=[{"event": "generation", "model": "openai/gpt-4o-mini"}],
    )
    assert result["ok"] is True
    statement = result["statement"]
    validate_statement(statement)
    assert statement["subject"][0]["name"] == "greeting.py"
    assert len(statement["subject"][0]["digest"]["sha256"]) == 64
    predicate = statement["predicate"]
    assert predicate["authorship"]["type"] == "AI_ASSISTED"
    assert predicate["authorship"]["humanAuthor"] == "Gagan R"
    assert predicate["promptHash"] == service.calculate_hash("Write a greeting function")["content_hash"]
    assert predicate["aiModel"]["model"] == "openai/gpt-4o-mini"

    envelope = result["envelope"]
    verified = service.verify_attestation(envelope)
    assert verified["ok"] is True and verified["valid"] is True
    assert verified["key_id"] == pair["key_id"]
    assert verified["artifact_name"] == "greeting.py"
    assert verified["content_hash_matches"] is True
    assert verified["statement"] == statement

    # Private key never appears in results.
    payload = json.dumps(result)
    assert "PRIVATE KEY" not in payload
    assert pair["private_key_pem"] not in payload


def test_tampered_code_fails_verification(monkeypatch):
    setup_env_keys(monkeypatch)
    result = service.create_attestation(
        SAMPLE, artifact_name="greeting.py", authorship_scenario="HUMAN_ONLY"
    )
    envelope = result["envelope"]
    # Modify the payload directly -> signature must fail.
    import base64

    payload = json.loads(base64.b64decode(envelope["payload"]))
    payload["subject"][0]["name"] = "evil.py"
    envelope["payload"] = base64.b64encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).decode()
    verified = service.verify_attestation(envelope)
    assert verified["valid"] is False

    # Content hash verification detects modifications to source.
    original_hash = result["statement"]["subject"][0]["digest"]["sha256"]
    check = service.verify_hash(SAMPLE + "\n# modified", original_hash)
    assert check["valid"] is False and check["tampered"] is True


def test_create_passport_data_approval_and_statement(monkeypatch):
    setup_env_keys(monkeypatch)
    risky = 'import os\nos.system("ls")\n'
    data = service.create_passport_data(
        risky,
        artifact_name="danger.py",
        authorship_scenario="AI_ASSISTED",
    )
    assert data["ok"] is True
    assert data["analysis"]["risk"]["level"] == "HIGH"
    assert data["approval"]["required"] is True
    assert data["approval"]["status"] == "PENDING_HUMAN_APPROVAL"
    validate_statement(data["statement"])
    assert data["statement"]["predicate"]["risk"]["level"] == "HIGH"
    json.dumps(data)

    approved = service.create_passport_data(
        risky,
        artifact_name="danger.py",
        authorship_scenario="AI_ASSISTED",
        approval={"approved": True, "approver": "Gagan R", "approved_at": "2026-01-01T00:00:00Z"},
    )
    assert approved["approval"]["approved"] is True
    assert approved["approval"]["status"] == "APPROVED"
    assert approved["statement"]["predicate"]["approval"]["approver"] == "Gagan R"


def test_sign_rejects_invalid_statement_and_verify_bad_input(monkeypatch):
    setup_env_keys(monkeypatch)
    assert service.sign_attestation({"not": "a statement"})["ok"] is False
    assert service.verify_attestation({"payload": "abc"})["valid"] is False


def test_key_auto_generation_from_settings_paths(monkeypatch, tmp_path):
    monkeypatch.delenv("PASSPORT_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("PASSPORT_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("PASSPORT_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("PASSPORT_PUBLIC_KEY_PATH", raising=False)
    settings = Settings(
        private_key_path=str(tmp_path / "keys" / "private.pem"),
        public_key_path=str(tmp_path / "keys" / "public.pem"),
        auto_generate_keys=True,
    )
    result = service.create_attestation(
        SAMPLE, artifact_name="a.py", authorship_scenario="HUMAN_ONLY", settings=settings
    )
    assert result["ok"] is True
    assert (tmp_path / "keys" / "private.pem").exists()
    assert stat.S_IMODE(os.stat(tmp_path / "keys" / "private.pem").st_mode) == 0o600
    info = service.ensure_keypair(settings)
    assert info["key_id"] == result["key_id"]
    assert len(info["key_id"]) == 64
    assert "private" not in json.dumps(info).lower()


def test_calculate_hash_and_generate_code_without_api_key(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    hashes = service.calculate_hash("abc", {"name": "demo"})
    assert hashes["ok"] is True and len(hashes["content_hash"]) == 64
    result = service.generate_code("write a function")
    assert result["ok"] is False
    assert result["code"] == "missing_api_key"


def test_verify_rekor_entry_resolves_file_key_without_explicit_pem(monkeypatch, tmp_path):
    monkeypatch.delenv("PASSPORT_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("PASSPORT_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("PASSPORT_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("PASSPORT_PUBLIC_KEY_PATH", raising=False)
    settings = Settings(
        private_key_path=str(tmp_path / "keys" / "private.pem"),
        public_key_path=str(tmp_path / "keys" / "public.pem"),
        auto_generate_keys=True,
    )
    pair = service.ensure_keypair(settings)
    seen = {}

    def fake_verify_entry(self, uuid, envelope, public_key_pem=None):
        seen["public_key_pem"] = public_key_pem
        seen["uuid"] = uuid
        return {"ok": True, "verified": True}

    monkeypatch.setattr(service.rekor.RekorClient, "verify_entry", fake_verify_entry)
    result = service.verify_rekor_entry(
        "abc123", {"payload": "e30=", "payloadType": "application/vnd.in-toto+json", "signatures": []},
        settings=settings,
    )
    assert result["ok"] is True and result["verified"] is True
    assert seen["public_key_pem"] == pair["public_key_pem"]
    assert seen["uuid"] == "abc123"
