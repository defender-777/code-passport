"""End-to-end offline bundle verification including transparency evidence."""

import base64
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crypto.dsse import sign_envelope
from crypto.intoto import build_statement
from crypto.keys import generate_keypair, load_private_key
from crypto.offline import verify_offline_passport


def _signed_note(private, origin, root):
    der_public = private.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    note = f"{origin}\n1\n{base64.b64encode(root).decode()}\n"
    sig = hashlib.sha256(der_public).digest()[:4] + private.sign(note.encode())
    return note + f"\n— {origin} {base64.b64encode(sig).decode()}\n"


def _bundle():
    source = "print('offline bundle')\n"
    pair = generate_keypair()
    statement = build_statement(
        artifact_name="bundle.py",
        content_hash=hashlib.sha256(source.encode()).hexdigest(),
        authorship_type="HUMAN_ONLY",
        human_author="Unit Test",
        ai_model=None,
        prompt_hash=None,
        approval={"required": False, "status": "NOT_REQUIRED"},
        risk={"level": "LOW"},
    )
    entry = b'{"kind":"dsse","spec":{"data":"test"}}'
    leaf = hashlib.sha256(b"\x00" + entry).digest()
    log_private = Ed25519PrivateKey.generate()
    log_public = (
        log_private.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    origin = "rekor.test"
    checkpoint = _signed_note(log_private, origin, leaf)
    return (
        source,
        pair,
        log_public,
        {
            "dsse_envelope": sign_envelope(
                statement, load_private_key(pair["private_key_pem"])
            ),
            "rekor": {
                "uuid": hashlib.sha256(b"\x00" + entry).hexdigest(),
                "inclusion_proof": {
                    "logIndex": 0,
                    "treeSize": 1,
                    "rootHash": leaf.hex(),
                    "hashes": [],
                    "checkpoint": checkpoint,
                    "canonicalized_entry_b64": base64.b64encode(entry).decode(),
                },
            },
        },
    )


def test_bundle_verifies_dsse_content_and_rekor_proof_offline():
    source, pair, log_public, bundle = _bundle()
    result = verify_offline_passport(
        bundle,
        trusted_public_key_pem=pair["public_key_pem"],
        source_code=source,
        trusted_rekor_public_key_pem=log_public,
        expected_rekor_origin="rekor.test",
    )
    assert result["valid"] is True
    assert result["signature_valid"] is True
    assert result["content_hash_valid"] is True
    assert result["rekor_inclusion_valid"] is True


def test_bundle_rejects_tampered_rekor_entry_bytes():
    source, pair, log_public, bundle = _bundle()
    bundle["rekor"]["inclusion_proof"]["canonicalized_entry_b64"] = base64.b64encode(
        b"attacker"
    ).decode()
    result = verify_offline_passport(
        bundle,
        trusted_public_key_pem=pair["public_key_pem"],
        source_code=source,
        trusted_rekor_public_key_pem=log_public,
        expected_rekor_origin="rekor.test",
    )
    assert result["valid"] is False
    assert result["rekor_inclusion_valid"] is False


def test_bundle_rejects_wrong_rekor_trust_anchor():
    source, pair, _log_public, bundle = _bundle()
    wrong = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    result = verify_offline_passport(
        bundle,
        trusted_public_key_pem=pair["public_key_pem"],
        source_code=source,
        trusted_rekor_public_key_pem=wrong,
    )
    assert result["valid"] is False
    assert result["rekor_inclusion_valid"] is False
