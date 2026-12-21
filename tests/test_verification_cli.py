"""CLI tests for exit codes, JSON output and inspect."""

from __future__ import annotations

import json

from _verification_helpers import (
    SAMPLE_CODE,
    install_env_keys,
    make_attestation,
    make_bundle,
    make_rekor_record,
    refresh_manifest,
)
from crypto.keys import generate_keypair
from verification import bundle as bundle_mod
from verification.validator import load_bundle
from verification.cli import (
    EXIT_ERROR,
    EXIT_INCOMPLETE,
    EXIT_INVALID,
    EXIT_VALID,
    main,
)


def _tampered_artifact_zip(tmp_path, monkeypatch):
    install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    files = load_bundle(created["zip"])["files"]
    files["artifact/add.py"] += b"\n# changed\n"
    refresh_manifest(files)
    out = tmp_path / "tampered.zip"
    bundle_mod.write_bundle_zip(files, out)
    return out


def _incomplete_zip(tmp_path, monkeypatch):
    pair = install_env_keys(monkeypatch)
    rekor_pair = generate_keypair()
    attestation = make_attestation()
    record = make_rekor_record(
        attestation["envelope"],
        attestation["public_key_pem"],
        include_checkpoint=False,
        checkpoint_keypair=None,
    )
    bundle_mod.create_bundle_from_attestation(
        tmp_path / "bundle",
        attestation,
        SAMPLE_CODE,
        rekor_record=record,
        zip_path=tmp_path / "incomplete.zip",
    )
    return tmp_path / "incomplete.zip"


def test_cli_valid_exit_code_and_human_output(tmp_path, monkeypatch, capsys):
    install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    code = main(["verify", str(created["zip"])])
    out = capsys.readouterr().out
    assert code == EXIT_VALID
    assert "CODE PASSPORT VERIFICATION REPORT" in out
    assert "[PASS] Artifact digest" in out
    assert "[NOT CHECKED] Rekor inclusion" in out
    assert "Final Status: VALID" in out


def test_cli_valid_json_output(tmp_path, monkeypatch, capsys):
    install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    code = main(["verify", str(created["zip"]), "--offline", "--json"])
    out = capsys.readouterr().out
    assert code == EXIT_VALID
    payload = json.loads(out)
    assert payload["status"] == "VALID"
    assert payload["checks"]["dsse_signature"]["status"] == "PASS"


def test_cli_invalid_exit_code(tmp_path, monkeypatch, capsys):
    tampered = _tampered_artifact_zip(tmp_path, monkeypatch)
    code = main(["verify", str(tampered)])
    out = capsys.readouterr().out
    assert code == EXIT_INVALID
    assert "Final Status: INVALID" in out


def test_cli_incomplete_exit_code(tmp_path, monkeypatch, capsys):
    path = _incomplete_zip(tmp_path, monkeypatch)
    code = main(["verify", str(path)])
    out = capsys.readouterr().out
    assert code == EXIT_INCOMPLETE
    assert "Final Status: INCOMPLETE" in out


def test_cli_execution_errors_exit_3(tmp_path, capsys):
    assert main(["verify", str(tmp_path / "missing.zip")]) == EXIT_ERROR
    capsys.readouterr()
    assert main([]) == EXIT_ERROR
    capsys.readouterr()
    assert (
        main(["verify", str(tmp_path / "missing.zip"), "--not-an-option"]) == EXIT_ERROR
    )
    capsys.readouterr()
    assert (
        main(["verify", str(tmp_path / "x.zip"), "--offline", "--online"]) == EXIT_ERROR
    )


def test_cli_bad_trust_policy_file_exit_3(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    bad_policy = tmp_path / "policy.json"
    bad_policy.write_text("{not json", encoding="utf-8")
    assert (
        main(["verify", str(created["zip"]), "--trust-policy", str(bad_policy)])
        == EXIT_ERROR
    )
    capsys.readouterr()
    bad_policy.write_text(json.dumps({"unknown": True}), encoding="utf-8")
    assert (
        main(["verify", str(created["zip"]), "--trust-policy", str(bad_policy)])
        == EXIT_ERROR
    )
    capsys.readouterr()
    assert (
        main(
            [
                "verify",
                str(created["zip"]),
                "--trust-policy",
                str(tmp_path / "nope.json"),
            ]
        )
        == EXIT_ERROR
    )


def test_cli_trust_policy_options(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    pair = install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps({"trusted_key_ids": [pair["key_id"]]}), encoding="utf-8"
    )
    assert (
        main(
            [
                "verify",
                str(created["zip"]),
                "--trust-policy",
                str(policy_path),
                "--json",
            ]
        )
        == EXIT_VALID
    )
    capsys.readouterr()
    # untrusted key id -> INVALID
    assert (
        main(
            [
                "verify",
                str(created["zip"]),
                "--trusted-key-id",
                "0" * 64,
                "--require-trusted-signer",
            ]
        )
        == EXIT_INVALID
    )
    capsys.readouterr()
    # trusted public key PEM file -> VALID
    pem_path = tmp_path / "public.pem"
    pem_path.write_text(pair["public_key_pem"], encoding="utf-8")
    assert (
        main(["verify", str(created["zip"]), "--trusted-key-pem", str(pem_path)])
        == EXIT_VALID
    )


def test_cli_rejects_optional_files_outside_working_directory(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    outside_file = tmp_path.parent / f"{tmp_path.name}-outside.pem"
    outside_file.write_text("not a trusted key", encoding="utf-8")
    try:
        code = main(
            ["verify", str(created["zip"]), "--trusted-key-pem", str(outside_file)]
        )
        captured = capsys.readouterr()
        assert code == EXIT_ERROR
        assert "inside the current working directory" in captured.err
    finally:
        outside_file.unlink(missing_ok=True)


def test_cli_inspect(tmp_path, monkeypatch, capsys):
    install_env_keys(monkeypatch)
    created = make_bundle(tmp_path)
    code = main(["inspect", str(created["zip"])])
    out = capsys.readouterr().out
    assert code == EXIT_VALID
    assert "passport.json" in out
    assert "add.py" in out
    assert "verification-bundle" not in out

    code = main(["inspect", str(created["dir"]), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_VALID
    assert payload["artifact"]["name"] == "add.py"
    assert payload["has_manifest"] is True

    corrupt = tmp_path / "corrupt.zip"
    corrupt.write_bytes(b"nope")
    assert main(["inspect", str(corrupt)]) == EXIT_ERROR
    assert main(["inspect", str(corrupt), "--json"]) == EXIT_ERROR
    capsys.readouterr()
