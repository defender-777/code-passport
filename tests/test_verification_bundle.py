"""Tests for the portable verification bundle generator."""

import json
import zipfile

import pytest

from _verification_helpers import (
    SAMPLE_CODE,
    install_env_keys,
    make_attestation,
    make_bundle,
)
from verification import bundle as bundle_mod
from verification.validator import inspect_bundle, load_bundle


def test_bundle_contains_expected_layout_and_manifest(tmp_path, monkeypatch):
    install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    files = load_bundle(created["dir"])["files"]
    expected = {
        "passport.json",
        "artifact/add.py",
        "attestation/envelope.json",
        "attestation/statement.json",
        "keys/public_key.pem",
        "verification/manifest.json",
    }
    assert expected <= set(files)
    assert not any(p.startswith("transparency/") for p in files)

    passport = json.loads(files["passport.json"])
    assert passport["artifact"]["sha256"] == created["result"]["artifact_sha256"]
    assert passport["transparency"]["available"] is False

    manifest = json.loads(files["verification/manifest.json"])
    paths = {entry["path"] for entry in manifest["files"]}
    assert paths == expected - {"verification/manifest.json"}
    required = set(manifest["required_files"])
    assert expected - {"verification/manifest.json"} <= required
    assert manifest["optional_files"] == sorted(bundle_mod.OPTIONAL_TRANSPARENCY_FILES)
    for entry in manifest["files"]:
        if entry["role"] in {"rekor_entry", "inclusion_proof", "signed_checkpoint"}:
            assert entry["required"] is False


def test_bundle_zip_roundtrip_and_determinism(tmp_path, monkeypatch):
    install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    zip_path = created["zip"]
    with zipfile.ZipFile(zip_path) as zf:
        names = zf.namelist()
    assert names
    assert all(name.startswith("verification-bundle/") for name in names)

    from_zip = load_bundle(zip_path)["files"]
    from_dir = load_bundle(created["dir"])["files"]
    assert from_zip == from_dir

    # deterministic serialization: same inputs produce identical manifest digest
    files_a = bundle_mod.build_bundle_files(
        artifact_name="add.py",
        artifact_content=SAMPLE_CODE,
        envelope=created["attestation"]["envelope"],
        public_key_pem=created["attestation"]["public_key_pem"],
        created_at="2026-01-01T00:00:00Z",
    )
    files_b = bundle_mod.build_bundle_files(
        artifact_name="add.py",
        artifact_content=SAMPLE_CODE,
        envelope=created["attestation"]["envelope"],
        public_key_pem=created["attestation"]["public_key_pem"],
        created_at="2026-01-01T00:00:00Z",
    )
    assert files_a == files_b
    zip_a = bundle_mod.write_bundle_zip(files_a, tmp_path / "a.zip")
    zip_b = bundle_mod.write_bundle_zip(files_b, tmp_path / "b.zip")
    assert zip_a.read_bytes() == zip_b.read_bytes()


def test_bundle_rejects_private_key_and_secret_material(tmp_path, monkeypatch):
    pair = install_env_keys(monkeypatch)
    attestation = make_attestation()
    with pytest.raises(bundle_mod.BundleError) as exc_info:
        bundle_mod.build_bundle_files(
            artifact_name="add.py",
            artifact_content=SAMPLE_CODE,
            envelope=attestation["envelope"],
            public_key_pem=pair["private_key_pem"],
        )
    assert exc_info.value.code in {"invalid_public_key", "private_key_in_bundle"}

    # Secret scan applies to generated metadata too
    from agent import passport_service as service

    statement = json.loads(json.dumps(attestation["statement"]))
    statement["predicate"]["notes"] = "ghp_" + "A" * 24
    signed = service.sign_attestation(statement)
    assert signed["ok"] is True
    bad_attestation = dict(attestation)
    bad_attestation["statement"] = statement
    bad_attestation["envelope"] = signed["envelope"]
    with pytest.raises(bundle_mod.BundleError) as exc_info:
        bundle_mod.create_bundle_from_attestation(
            tmp_path / "bad", bad_attestation, SAMPLE_CODE
        )
    assert exc_info.value.code == "secret_material_detected"


def test_bundle_rejects_unsafe_artifact_names_and_mismatches(tmp_path, monkeypatch):
    install_env_keys(monkeypatch)
    attestation = make_attestation()
    for bad_name in ["../escape.py", "a/b.py", "..", "C:evil.py", "x\x00.py"]:
        with pytest.raises(bundle_mod.BundleError) as exc_info:
            bundle_mod.build_bundle_files(
                artifact_name=bad_name,
                artifact_content=SAMPLE_CODE,
                envelope=attestation["envelope"],
                public_key_pem=attestation["public_key_pem"],
            )
        assert exc_info.value.code == "invalid_artifact_name"

    with pytest.raises(bundle_mod.BundleError) as exc_info:
        bundle_mod.build_bundle_files(
            artifact_name="add.py",
            artifact_content=SAMPLE_CODE + "# changed\n",
            envelope=attestation["envelope"],
            public_key_pem=attestation["public_key_pem"],
        )
    assert exc_info.value.code == "subject_artifact_mismatch"


def test_bundle_includes_rekor_evidence_when_available(tmp_path, monkeypatch):
    from _verification_helpers import make_rekor_record

    install_env_keys(monkeypatch)
    rekor_pair = install_env_keys(monkeypatch)
    attestation = make_attestation()
    record = make_rekor_record(
        attestation["envelope"],
        attestation["public_key_pem"],
        checkpoint_keypair=rekor_pair,
    )
    result = bundle_mod.create_bundle_from_attestation(
        tmp_path / "bundle",
        attestation,
        SAMPLE_CODE,
        rekor_record=record,
        zip_path=tmp_path / "bundle.zip",
    )
    assert result["transparency"]["available"] is True
    files = load_bundle(tmp_path / "bundle.zip")["files"]
    assert "transparency/rekor_entry.json" in files
    assert "transparency/inclusion_proof.json" in files
    assert "transparency/signed_checkpoint.json" in files
    manifest = json.loads(files["verification/manifest.json"])
    for entry in manifest["files"]:
        if entry["path"].startswith("transparency/"):
            assert entry["required"] is False
    proof = json.loads(files["transparency/inclusion_proof.json"])
    assert proof["log_index"] == 0 and proof["tree_size"] == 1
    assert len(proof["root_hash"]) == 64


def test_inspect_bundle_lists_roles(tmp_path, monkeypatch):
    install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    summary = inspect_bundle(created["zip"])
    roles = {entry["role"] for entry in summary["files"]}
    assert {
        "passport",
        "artifact",
        "attestation_envelope",
        "attestation_statement",
        "public_key",
    }.issubset(roles)
    assert summary["has_manifest"] is True
    assert summary["artifact"]["name"] == "add.py"
