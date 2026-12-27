"""Shared helpers for verification bundle tests (generated keys only)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import zipfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization

from crypto import dsse, intoto, keys as crypto_keys
from crypto.keys import generate_keypair
from verification import bundle as bundle_mod
from verification import report as report_mod

SAMPLE_CODE = "def add(a: int, b: int) -> int:\n    return a + b\n"


def install_env_keys(monkeypatch):
    pair = generate_keypair()
    monkeypatch.setenv("PASSPORT_PRIVATE_KEY", pair["private_key_pem"])
    monkeypatch.setenv("PASSPORT_PUBLIC_KEY", pair["public_key_pem"])
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    return pair


def make_attestation(artifact_name="add.py", code=SAMPLE_CODE, **kwargs):
    from agent import passport_service as service

    return service.create_attestation(
        code,
        artifact_name=artifact_name,
        authorship_scenario="HUMAN_ONLY",
        human_author="Gagan R",
        **kwargs,
    )


def sign_checkpoint(
    keypair: dict[str, str], *, origin: str, tree_size: int, root_hash_hex: str
) -> str:
    private_key = serialization.load_pem_private_key(
        keypair["private_key_pem"].encode("utf-8"), password=None
    )
    root_b64 = base64.b64encode(bytes.fromhex(root_hash_hex)).decode("ascii")
    body_text = f"{origin}\n{tree_size}\n{root_b64}"
    body_bytes = (body_text + "\n").encode("utf-8")
    sig = private_key.sign(body_bytes)
    return f"{body_text}\n\n— {origin} {base64.b64encode(sig).decode('ascii')}"


def make_rekor_record(
    envelope: dict[str, Any],
    public_key_pem: str,
    *,
    uuid: str | None = None,
    log_id: str = "c" * 64,
    origin: str = "rekor.sigstore.dev",
    checkpoint_key: dict[str, str] | None = None,
    checkpoint_keypair: dict[str, str] | None = None,
    include_proof: bool = True,
    include_checkpoint: bool = True,
    tamper_proof: bool = False,
    tamper_checkpoint: bool = False,
    tamper_binding: bool = False,
    tree_size: int = 1,
    log_index: int = 0,
    proof_log_index: int | None = None,
) -> dict[str, Any]:
    """Build a Rekor-API-shaped record for a signed DSSE envelope."""
    payload = base64.b64decode(envelope["payload"])
    payload_hash = hashlib.sha256(payload).hexdigest()
    envelope_bytes = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    envelope_hash = hashlib.sha256(envelope_bytes).hexdigest()
    body = {
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "envelopeHash": {"algorithm": "sha256", "value": envelope_hash},
            "payloadHash": {"algorithm": "sha256", "value": payload_hash},
            "signatures": [
                {
                    "signature": envelope["signatures"][0]["sig"],
                    "verifier": base64.b64encode(public_key_pem.encode("utf-8")).decode(
                        "ascii"
                    ),
                }
            ],
        },
    }
    if tamper_binding:
        body["spec"]["payloadHash"]["value"] = "0" * 64
    body_bytes = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    leaf_hash = hashlib.sha256(b"\x00" + body_bytes).hexdigest()
    uuid = uuid or leaf_hash
    proof_log_index = log_index if proof_log_index is None else proof_log_index
    if tree_size == 1:
        hashes: list[str] = []
        root_hash = leaf_hash
        proof_log_index = 0
    elif tree_size == 2 and proof_log_index == 0:
        sibling = hashlib.sha256(b"1sibling").hexdigest()
        hashes = [sibling]
        root_hash = hashlib.sha256(
            b"\x01" + bytes.fromhex(leaf_hash) + bytes.fromhex(sibling)
        ).hexdigest()
    else:
        raise ValueError("unsupported test tree size")

    verification: dict[str, Any] = {}
    if include_proof:
        proof_hashes = list(hashes)
        proof_root = root_hash
        if tamper_proof:
            proof_root = "0" * 64
        inclusion: dict[str, Any] = {
            "logIndex": proof_log_index,
            "treeSize": tree_size,
            "rootHash": proof_root,
            "hashes": proof_hashes,
        }
        if include_checkpoint and checkpoint_keypair is not None:
            note = sign_checkpoint(
                checkpoint_keypair,
                origin=origin,
                tree_size=tree_size,
                root_hash_hex=root_hash,
            )
            if tamper_checkpoint:
                # flip one character inside the base64 signature value
                head, sigblock = note.rsplit("— ", 1)
                name, sig_value = sigblock.split(" ", 1)
                flipped = ("A" if sig_value[0] != "A" else "B") + sig_value[1:]
                note = head + "— " + name + " " + flipped
            inclusion["checkpoint"] = note
        elif include_checkpoint and checkpoint_key is not None:
            note = sign_checkpoint(
                checkpoint_key,
                origin=origin,
                tree_size=tree_size,
                root_hash_hex=root_hash,
            )
            inclusion["checkpoint"] = note
        verification["inclusionProof"] = inclusion
    record = {
        "body": base64.b64encode(body_bytes).decode("ascii"),
        "integratedTime": 1700000000,
        "logID": log_id,
        "logIndex": log_index,
        "verification": verification,
    }
    return {
        "ok": True,
        "uuid": uuid,
        "log_index": log_index,
        "integrated_time": 1700000000,
        "log_id": log_id,
        "rekor_url": "https://rekor.example",
        "raw": {uuid: record},
    }


def make_bundle(
    tmp_path: Path,
    *,
    artifact_name: str = "add.py",
    code: str = SAMPLE_CODE,
    zip_name: str | None = "bundle.zip",
    rekor_record: dict[str, Any] | None = None,
    trust_rekor_keypair: dict[str, str] | None = None,
    parent: Path | None = None,
) -> dict[str, Any]:
    """Create a signed attestation and export a bundle dir (+ optional zip)."""
    attestation = make_attestation(artifact_name=artifact_name, code=code)
    base = parent or tmp_path
    zip_path = base / zip_name if zip_name else None
    kwargs: dict[str, Any] = {"zip_path": zip_path}
    if rekor_record is not None:
        kwargs["rekor_record"] = rekor_record
    result = bundle_mod.create_bundle_from_attestation(
        base / "bundle", attestation, code, **kwargs
    )
    return {
        "attestation": attestation,
        "result": result,
        "zip": zip_path,
        "dir": base / "bundle",
    }


def read_files_from_bundle_dir(bundle_dir: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for path in sorted(bundle_dir.rglob("*")):
        if path.is_file():
            files[path.relative_to(bundle_dir).as_posix()] = path.read_bytes()
    return files


def rewrite_zip_from_files(zip_path: Path, files: dict[str, bytes]) -> Path:
    # write_bundle_zip adds the verification-bundle/ root prefix itself
    bundle_mod.write_bundle_zip(files, zip_path)
    return zip_path


def mutate_zip(zip_path: Path, mutator) -> Path:
    loaded = bundle_mod.load_bundle if hasattr(bundle_mod, "load_bundle") else None
    from verification.validator import load_bundle

    files = load_bundle(zip_path)["files"]
    mutator(files)
    bundle_mod.write_bundle_zip(files, zip_path)
    return zip_path


def refresh_manifest(files: dict[str, bytes]) -> None:
    """Recompute manifest digests/self-integrity after test-side edits."""
    from crypto import hashing

    manifest = json.loads(files[bundle_mod.MANIFEST_PATH].decode("utf-8"))
    for entry in manifest["files"]:
        rel = entry["path"]
        if rel in files:
            data = files[rel]
            entry["sha256"] = hashlib.sha256(data).hexdigest()
            entry["size"] = len(data)
    body = {k: v for k, v in manifest.items() if k != "self_integrity"}
    manifest["self_integrity"] = {
        "algorithm": "sha256",
        "value": hashlib.sha256(hashing.canonical_json(body)).hexdigest(),
        "covers": "manifest content excluding self_integrity",
    }
    files[bundle_mod.MANIFEST_PATH] = (
        json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")


def resign_statement(
    files: dict[str, bytes], statement: dict[str, Any], private_key_pem: str
) -> None:
    """Replace statement.json + signed envelope with a re-signed statement."""
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"), password=None
    )
    envelope = dsse.sign_envelope(statement, private_key)
    files[bundle_mod.STATEMENT_PATH] = (
        json.dumps(statement, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    files[bundle_mod.ENVELOPE_PATH] = (
        json.dumps(envelope, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    refresh_manifest(files)


def check_status(report: dict[str, Any], check_id: str) -> str:
    return report["checks"][check_id]["status"]


def build_raw_zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path
