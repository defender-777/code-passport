"""Tests for the offline verification engine, bundle safety and trust policies."""

from __future__ import annotations

import base64
import json
import zipfile

import pytest

from _verification_helpers import (
    SAMPLE_CODE,
    build_raw_zip,
    check_status,
    install_env_keys,
    make_attestation,
    make_bundle,
    make_rekor_record,
    mutate_zip,
    refresh_manifest,
    resign_statement,
    rewrite_zip_from_files,
)
from crypto.keys import generate_keypair
from verification import bundle as bundle_mod
from verification.report import FAIL, INCOMPLETE, INVALID, NOT_CHECKED, PASS, VALID
from verification.trust import TrustPolicy
from verification.validator import (
    BundleLimits,
    BundleLoadError,
    load_bundle,
    validate_bundle,
)


def _base_bundle(tmp_path, monkeypatch, **kwargs):
    install_env_keys(monkeypatch)
    return make_bundle(tmp_path, **kwargs)


# ---------------------------------------------------------------------------
# Happy path and round trip
# ---------------------------------------------------------------------------


def test_valid_bundle_verifies_offline_from_dir_and_zip(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    for target in (created["zip"], created["dir"]):
        report = validate_bundle(target)
        assert report["status"] == VALID
        assert check_status(report, "artifact_digest") == PASS
        assert check_status(report, "dsse_signature") == PASS
        assert check_status(report, "intoto_statement") == PASS
        assert check_status(report, "subject_binding") == PASS
        assert check_status(report, "bundle_integrity") == PASS
        assert check_status(report, "rekor_inclusion") == NOT_CHECKED
        assert (
            report["checks"]["rekor_inclusion"]["details"]["evidence_present"] is False
        )
        assert report["bundle"]["artifact_name"] == "add.py"
        assert report["bundle"]["attestation_type"] == "HUMAN_ONLY"
        assert report["trust"]["status"] == NOT_CHECKED
        # signature validity is kept separate from trustworthy provenance
        assert "does not prove" in report["signature_note"]


def test_export_import_roundtrip(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    files_dir = load_bundle(created["dir"])["files"]
    files_zip = load_bundle(created["zip"])["files"]
    assert files_dir == files_zip
    assert validate_bundle(created["zip"])["status"] == VALID
    # exporting the imported files again produces the same bundle
    rezip = rewrite_zip_from_files(tmp_path / "again.zip", files_zip)
    assert validate_bundle(rezip)["status"] == VALID
    assert load_bundle(rezip)["files"] == files_zip


# ---------------------------------------------------------------------------
# Tamper detection
# ---------------------------------------------------------------------------


def test_modified_artifact_detected(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    path = tmp_path / "tampered.zip"

    def mutate(files):
        files["artifact/add.py"] += b"\n# tampered\n"
        refresh_manifest(files)

    load_bundle(created["zip"])
    files = load_bundle(created["zip"])["files"]
    mutate(files)
    rewrite_zip_from_files(path, files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert check_status(report, "artifact_digest") == FAIL
    assert (
        report["checks"]["artifact_digest"]["error_code"] == "artifact_digest_mismatch"
    )
    assert check_status(report, "subject_binding") == FAIL
    assert check_status(report, "dsse_signature") == PASS
    assert check_status(report, "bundle_integrity") == PASS


def test_modified_dsse_envelope_detected(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    files = load_bundle(created["zip"])["files"]
    envelope = json.loads(files["attestation/envelope.json"])
    payload = json.loads(base64.b64decode(envelope["payload"]))
    payload["predicate"]["risk"]["level"] = "HIGH"
    envelope["payload"] = base64.b64encode(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).decode("ascii")
    files["attestation/envelope.json"] = json.dumps(
        envelope, sort_keys=True, indent=2
    ).encode()
    refresh_manifest(files)
    path = rewrite_zip_from_files(tmp_path / "tampered-envelope.zip", files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert check_status(report, "dsse_signature") == FAIL
    assert check_status(report, "intoto_statement") == FAIL
    assert (
        report["checks"]["intoto_statement"]["error_code"]
        == "statement_envelope_mismatch"
    )


def test_invalid_signature_detected(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    files = load_bundle(created["zip"])["files"]
    envelope = json.loads(files["attestation/envelope.json"])
    sig = envelope["signatures"][0]["sig"]
    flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
    envelope["signatures"][0]["sig"] = flipped
    files["attestation/envelope.json"] = json.dumps(
        envelope, sort_keys=True, indent=2
    ).encode()
    refresh_manifest(files)
    path = rewrite_zip_from_files(tmp_path / "bad-sig.zip", files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert check_status(report, "dsse_signature") == FAIL
    assert report["checks"]["dsse_signature"]["error_code"] == "invalid_signature"
    assert check_status(report, "bundle_integrity") == PASS
    assert check_status(report, "intoto_statement") == PASS


def test_wrong_public_key_detected(tmp_path, monkeypatch):
    pair = install_env_keys(monkeypatch)
    attestation = make_attestation()
    other = generate_keypair()
    files = bundle_mod.build_bundle_files(
        artifact_name="add.py",
        artifact_content=SAMPLE_CODE,
        envelope=attestation["envelope"],
        public_key_pem=other["public_key_pem"],
        verify_signature=False,
    )
    path = rewrite_zip_from_files(tmp_path / "wrong-key.zip", files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert check_status(report, "dsse_signature") == FAIL
    assert report["checks"]["dsse_signature"]["error_code"] == "invalid_signature"
    assert report["bundle"]["signer_key_id"] == other["key_id"]
    assert pair["key_id"] != other["key_id"]


def test_invalid_in_toto_subject_digest_detected(tmp_path, monkeypatch):
    pair = install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    files = load_bundle(created["zip"])["files"]
    statement = json.loads(files["attestation/statement.json"])
    wrong_digest = "0" * 64
    statement["subject"][0]["digest"]["sha256"] = wrong_digest
    statement["predicate"]["contentHash"] = {
        "algorithm": "sha256",
        "value": wrong_digest,
    }
    resign_statement(files, statement, pair["private_key_pem"])
    path = rewrite_zip_from_files(tmp_path / "bad-subject.zip", files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert check_status(report, "dsse_signature") == PASS
    assert check_status(report, "intoto_statement") == PASS
    assert check_status(report, "subject_binding") == FAIL
    assert (
        report["checks"]["subject_binding"]["error_code"] == "subject_digest_mismatch"
    )


# ---------------------------------------------------------------------------
# Bundle completeness, manifest, malformed input
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "removed,expected_code",
    [
        ("keys/public_key.pem", "missing_required_file"),
        ("attestation/envelope.json", "missing_required_file"),
        ("attestation/statement.json", "missing_required_file"),
        ("passport.json", "missing_required_file"),
        ("verification/manifest.json", "missing_required_file"),
        ("artifact/add.py", "missing_required_file"),
    ],
)
def test_missing_mandatory_files(tmp_path, monkeypatch, removed, expected_code):
    created = _base_bundle(tmp_path, monkeypatch)
    files = load_bundle(created["zip"])["files"]
    files.pop(removed)
    path = rewrite_zip_from_files(tmp_path / "missing.zip", files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert check_status(report, "bundle_integrity") == FAIL
    codes = json.dumps(report["checks"]["bundle_integrity"])
    assert expected_code in codes
    if removed == "artifact/add.py":
        assert check_status(report, "artifact_digest") == FAIL
    if removed == "keys/public_key.pem":
        assert check_status(report, "dsse_signature") == FAIL


def test_corrupted_zip_archive(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    bad = tmp_path / "corrupted.zip"
    bad.write_bytes(b"this is definitely not a zip archive")
    report = validate_bundle(bad)
    assert report["status"] == INVALID
    assert report["errors"][0]["code"] == "invalid_zip"
    assert check_status(report, "bundle_integrity") == FAIL


def test_missing_bundle_path(tmp_path):
    report = validate_bundle(tmp_path / "does-not-exist.zip")
    assert report["status"] == INVALID
    assert report["errors"][0]["code"] == "bundle_not_found"


@pytest.mark.parametrize(
    "bad_name",
    [
        "../evil.txt",
        "/etc/passwd",
        "verification-bundle/../../evil.txt",
        "a/../../../evil.txt",
        "..\\evil.txt",
        "C:/evil.txt",
        "a//b.txt",
        "./passport.json",
    ],
)
def test_zip_path_traversal_rejected(tmp_path, monkeypatch, bad_name):
    # a real bundle's members plus one malicious entry
    created = _base_bundle(tmp_path, monkeypatch)
    good = load_bundle(created["zip"])["files"]
    members = {f"verification-bundle/{k}": v for k, v in good.items()}
    members[bad_name] = b"evil"
    path = build_raw_zip(tmp_path / "traversal.zip", members)
    with pytest.raises(BundleLoadError) as exc_info:
        load_bundle(path)
    assert exc_info.value.code == "unsafe_bundle_path"
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert report["errors"][0]["code"] == "unsafe_bundle_path"
    # nothing was written outside the bundle
    assert not (tmp_path.parent / "evil.txt").exists()


def test_zip_symlink_and_duplicate_rejected(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    files = load_bundle(created["zip"])["files"]
    good = build_raw_zip(
        tmp_path / "good.zip",
        {f"verification-bundle/{k}": v for k, v in files.items()},
    )
    # symlink entry
    sym = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym, "w") as zf:
        for k, v in files.items():
            zf.writestr(f"verification-bundle/{k}", v)
        info = zipfile.ZipInfo("verification-bundle/link")
        info.external_attr = (0o120777 & 0xFFFF) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(BundleLoadError) as exc_info:
        load_bundle(sym)
    assert exc_info.value.code == "unsafe_bundle_path"

    # duplicate entry (same archive member name written twice)
    import warnings

    dup = tmp_path / "dup.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(dup, "w") as zf:
            for k, v in files.items():
                zf.writestr(f"verification-bundle/{k}", v)
            zf.writestr("verification-bundle/passport.json", files["passport.json"])
    with pytest.raises(BundleLoadError) as exc_info:
        load_bundle(dup)
    assert exc_info.value.code == "duplicate_bundle_path"
    assert good.exists()


def test_oversized_archive_and_limits_rejected(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    report = validate_bundle(created["zip"], limits=BundleLimits(max_archive_bytes=100))
    assert report["status"] == INVALID
    assert report["errors"][0]["code"] == "archive_too_large"

    report = validate_bundle(created["zip"], limits=BundleLimits(max_total_bytes=200))
    assert report["status"] == INVALID
    assert report["errors"][0]["code"] == "archive_too_large"

    report = validate_bundle(created["zip"], limits=BundleLimits(max_files=2))
    assert report["status"] == INVALID
    assert report["errors"][0]["code"] == "too_many_files"

    report = validate_bundle(created["zip"], limits=BundleLimits(max_depth=1))
    assert report["status"] == INVALID
    assert report["errors"][0]["code"] == "bundle_too_deep"


def test_malformed_json_handling(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    cases = [
        ("passport.json", "bundle_integrity"),
        ("attestation/envelope.json", "dsse_signature"),
        ("attestation/statement.json", "intoto_statement"),
    ]
    for target_path, check_id in cases:
        files = load_bundle(created["zip"])["files"]
        files[target_path] = b"{not valid json"
        refresh_manifest(files)
        path = rewrite_zip_from_files(tmp_path / "bad-json.zip", files)
        report = validate_bundle(path)
        assert report["status"] == INVALID
        assert check_status(report, check_id) == FAIL
        assert check_status(report, "bundle_integrity") in (PASS, FAIL)

    # unexpected JSON type (array instead of object)
    files = load_bundle(created["zip"])["files"]
    files["passport.json"] = b"[1, 2, 3]"
    refresh_manifest(files)
    path = rewrite_zip_from_files(tmp_path / "wrong-type.zip", files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert "unexpected_json_type" in json.dumps(report["checks"]["bundle_integrity"])


def test_manifest_modification_detected(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    # editing a file without updating the manifest
    files = load_bundle(created["zip"])["files"]
    files["passport.json"] = files["passport.json"].replace(
        b'"HUMAN_ONLY"', b'"HUMAN_ONLY" '
    )
    files["artifact/add.py"] += b"\n"
    path = rewrite_zip_from_files(tmp_path / "manifest-mismatch.zip", files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert check_status(report, "bundle_integrity") == FAIL
    codes = json.dumps(report["checks"]["bundle_integrity"])
    assert "manifest_digest_mismatch" in codes
    assert check_status(report, "artifact_digest") == FAIL

    # editing the manifest itself breaks self integrity
    files = load_bundle(created["zip"])["files"]
    manifest = json.loads(files["verification/manifest.json"])
    manifest["files"][0]["sha256"] = "0" * 64
    files["verification/manifest.json"] = json.dumps(
        manifest, sort_keys=True, indent=2
    ).encode()
    path = rewrite_zip_from_files(tmp_path / "manifest-tampered.zip", files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert check_status(report, "bundle_integrity") == FAIL
    codes = json.dumps(report["checks"]["bundle_integrity"])
    assert "manifest_self_integrity_mismatch" in codes


# ---------------------------------------------------------------------------
# Trust policy
# ---------------------------------------------------------------------------


def test_trusted_signer_policy(tmp_path, monkeypatch):
    pair = install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    policy_ok = TrustPolicy.from_dict(
        {"trusted_key_ids": [pair["key_id"]], "require_trusted_signer": True}
    )
    report = validate_bundle(created["zip"], trust_policy=policy_ok)
    assert report["status"] == VALID
    assert report["trust"]["status"] == PASS

    policy_bad = TrustPolicy.from_dict(
        {"trusted_key_ids": ["0" * 64], "require_trusted_signer": True}
    )
    report = validate_bundle(created["zip"], trust_policy=policy_bad)
    assert report["status"] == INVALID
    assert report["trust"]["status"] == FAIL
    assert report["trust"]["error_code"] == "untrusted_signer"

    policy_pem = TrustPolicy.from_dict(
        {"trusted_public_keys": [pair["public_key_pem"]]}
    )
    report = validate_bundle(created["zip"], trust_policy=policy_pem)
    assert report["status"] == VALID and report["trust"]["status"] == PASS

    # require_trusted_signer with no configured allowlist fails closed
    misconfigured = TrustPolicy.from_dict({"require_trusted_signer": True})
    report = validate_bundle(created["zip"], trust_policy=misconfigured)
    assert report["status"] == INVALID
    assert report["trust"]["status"] == FAIL


def test_trust_policy_validation_errors():
    from verification.trust import TrustPolicyError

    with pytest.raises(TrustPolicyError):
        TrustPolicy.from_dict({"unknown_field": 1})
    with pytest.raises(TrustPolicyError):
        TrustPolicy.from_dict({"trusted_public_keys": ["not a pem"]})
    with pytest.raises(TrustPolicyError):
        TrustPolicy.from_dict("not a dict")


# ---------------------------------------------------------------------------
# Rekor evidence (offline)
# ---------------------------------------------------------------------------


def test_missing_rekor_evidence_is_optional_offline(tmp_path, monkeypatch):
    created = _base_bundle(tmp_path, monkeypatch)
    report = validate_bundle(created["zip"])
    assert report["status"] == VALID
    assert check_status(report, "rekor_inclusion") == NOT_CHECKED
    assert report["checks"]["rekor_inclusion"]["details"]["evidence_present"] is False


def _rekor_bundle(tmp_path, monkeypatch, **record_kwargs):
    pair = install_env_keys(monkeypatch)
    rekor_pair = generate_keypair()
    attestation = make_attestation()
    record = make_rekor_record(
        attestation["envelope"],
        attestation["public_key_pem"],
        checkpoint_keypair=record_kwargs.pop("checkpoint_keypair", rekor_pair),
        **record_kwargs,
    )
    result = bundle_mod.create_bundle_from_attestation(
        tmp_path / "bundle",
        attestation,
        SAMPLE_CODE,
        rekor_record=record,
        zip_path=tmp_path / "bundle.zip",
    )
    return {"zip": tmp_path / "bundle.zip", "rekor_pair": rekor_pair, "result": result}


def test_rekor_evidence_verified_offline_with_trusted_log_key(tmp_path, monkeypatch):
    created = _rekor_bundle(tmp_path, monkeypatch)
    policy = TrustPolicy.from_dict(
        {
            "trusted_rekor_public_keys": [created["rekor_pair"]["public_key_pem"]],
            "trusted_rekor_origins": ["rekor.sigstore.dev"],
            "allowed_rekor_log_ids": ["c" * 64],
        }
    )
    report = validate_bundle(created["zip"], trust_policy=policy)
    assert report["status"] == VALID
    check = report["checks"]["rekor_inclusion"]
    assert check["status"] == PASS
    assert check["details"]["entry_binding"]["bound"] is True
    assert check["details"]["inclusion_proof_valid"] is True
    assert check["details"]["checkpoint"]["verified"] is True


def test_rekor_evidence_without_trusted_key_is_incomplete(tmp_path, monkeypatch):
    created = _rekor_bundle(tmp_path, monkeypatch)
    report = validate_bundle(created["zip"])
    assert check_status(report, "rekor_inclusion") == NOT_CHECKED
    assert report["checks"]["rekor_inclusion"]["details"]["evidence_present"] is True
    assert report["status"] == INCOMPLETE


def test_invalid_rekor_evidence_tampered_proof(tmp_path, monkeypatch):
    created = _rekor_bundle(
        tmp_path, monkeypatch, tamper_proof=True, include_checkpoint=False
    )
    policy = TrustPolicy.from_dict(
        {"trusted_rekor_public_keys": [created["rekor_pair"]["public_key_pem"]]}
    )
    report = validate_bundle(created["zip"], trust_policy=policy)
    assert report["status"] == INVALID
    assert check_status(report, "rekor_inclusion") == FAIL


def test_invalid_rekor_evidence_bad_checkpoint_signature(tmp_path, monkeypatch):
    created = _rekor_bundle(tmp_path, monkeypatch, tamper_checkpoint=True)
    policy = TrustPolicy.from_dict(
        {"trusted_rekor_public_keys": [created["rekor_pair"]["public_key_pem"]]}
    )
    report = validate_bundle(created["zip"], trust_policy=policy)
    assert report["status"] == INVALID
    assert check_status(report, "rekor_inclusion") == FAIL
    assert (
        report["checks"]["rekor_inclusion"]["error_code"]
        == "rekor_checkpoint_signature_invalid"
    )


def test_invalid_rekor_evidence_wrong_log_key(tmp_path, monkeypatch):
    created = _rekor_bundle(tmp_path, monkeypatch)
    other = generate_keypair()
    policy = TrustPolicy.from_dict(
        {"trusted_rekor_public_keys": [other["public_key_pem"]]}
    )
    report = validate_bundle(created["zip"], trust_policy=policy)
    assert report["status"] == INVALID
    assert check_status(report, "rekor_inclusion") == FAIL


def test_rekor_entry_binding_mismatch_detected(tmp_path, monkeypatch):
    created = _rekor_bundle(tmp_path, monkeypatch, tamper_binding=True)
    policy = TrustPolicy.from_dict(
        {"trusted_rekor_public_keys": [created["rekor_pair"]["public_key_pem"]]}
    )
    report = validate_bundle(created["zip"], trust_policy=policy)
    assert report["status"] == INVALID
    assert check_status(report, "rekor_inclusion") == FAIL
    assert report["checks"]["rekor_inclusion"]["error_code"] == "rekor_entry_not_bound"


def test_incomplete_rekor_evidence_missing_checkpoint(tmp_path, monkeypatch):
    created = _rekor_bundle(
        tmp_path, monkeypatch, include_checkpoint=False, checkpoint_keypair=None
    )
    report = validate_bundle(created["zip"])
    assert check_status(report, "rekor_inclusion") == NOT_CHECKED
    assert report["checks"]["rekor_inclusion"]["details"]["evidence_present"] is True
    assert report["status"] == INCOMPLETE


def test_corrupt_rekor_evidence_files(tmp_path, monkeypatch):
    created = _rekor_bundle(tmp_path, monkeypatch)
    files = load_bundle(created["zip"])["files"]
    files["transparency/inclusion_proof.json"] = b"{broken"
    refresh_manifest(files)
    path = rewrite_zip_from_files(tmp_path / "bad-rekor.zip", files)
    report = validate_bundle(path)
    assert check_status(report, "rekor_inclusion") == FAIL
    assert report["status"] == INVALID


def test_offline_verification_does_not_use_network(tmp_path, monkeypatch):
    created = _rekor_bundle(tmp_path, monkeypatch)

    class _ForbiddenClient:
        def __init__(self, *args, **kwargs):
            raise AssertionError("offline verification must not create a Rekor client")

    monkeypatch.setattr(
        "verification.validator.crypto_rekor.RekorClient", _ForbiddenClient
    )
    policy = TrustPolicy.from_dict(
        {"trusted_rekor_public_keys": [created["rekor_pair"]["public_key_pem"]]}
    )
    report = validate_bundle(created["zip"], mode="offline", trust_policy=policy)
    assert report["status"] == VALID
    assert check_status(report, "rekor_inclusion") == PASS


def test_non_ed25519_and_private_key_material_rejected(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    created = _base_bundle(tmp_path, monkeypatch)
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    files = load_bundle(created["zip"])["files"]
    files["keys/public_key.pem"] = rsa_pem
    refresh_manifest(files)
    path = rewrite_zip_from_files(tmp_path / "rsa-key.zip", files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert check_status(report, "dsse_signature") == FAIL
    assert check_status(report, "bundle_integrity") == FAIL
    assert "Ed25519" in json.dumps(report["checks"])

    pair = generate_keypair()
    files = load_bundle(created["zip"])["files"]
    files["keys/public_key.pem"] = pair["private_key_pem"].encode("utf-8")
    refresh_manifest(files)
    path = rewrite_zip_from_files(tmp_path / "private-key.zip", files)
    report = validate_bundle(path)
    assert report["status"] == INVALID
    assert check_status(report, "bundle_integrity") == FAIL
    assert "private key" in json.dumps(report["checks"])
    # never echo key material in the report
    assert pair["private_key_pem"].splitlines()[1] not in json.dumps(report)
