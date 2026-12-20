"""Offline passport verification tests; no Rekor/network dependency."""

import copy
import hashlib

from crypto.dsse import sign_envelope
from crypto.intoto import build_statement
from crypto.keys import generate_keypair, load_private_key
from crypto.offline import verify_offline_passport


def _bundle():
    pair = generate_keypair()
    source = "print('verified')\n"
    statement = build_statement(
        artifact_name="app.py",
        content_hash=hashlib.sha256(source.encode()).hexdigest(),
        authorship_type="HUMAN_ONLY",
        human_author="Test Author",
        ai_model=None,
        prompt_hash=None,
        approval={"required": False, "status": "NOT_REQUIRED"},
        risk={"level": "LOW"},
    )
    return (
        pair,
        source,
        {
            "statement": statement,
            "dsse_envelope": sign_envelope(
                statement, load_private_key(pair["private_key_pem"])
            ),
        },
    )


def test_offline_verification_accepts_valid_signature_and_content():
    pair, source, bundle = _bundle()
    result = verify_offline_passport(
        bundle, trusted_public_key_pem=pair["public_key_pem"], source_code=source
    )
    assert result["valid"] is True
    assert result["signature_valid"] is True
    assert result["content_hash_valid"] is True


def test_offline_verification_detects_content_tampering():
    pair, source, bundle = _bundle()
    result = verify_offline_passport(
        bundle,
        trusted_public_key_pem=pair["public_key_pem"],
        source_code=source + "# tampered",
    )
    assert result["valid"] is False
    assert result["signature_valid"] is True
    assert result["content_hash_valid"] is False


def test_offline_verification_rejects_invalid_signature():
    pair, source, bundle = _bundle()
    tampered = copy.deepcopy(bundle)
    tampered["dsse_envelope"]["signatures"][0]["sig"] = "AAAA"
    result = verify_offline_passport(
        tampered, trusted_public_key_pem=pair["public_key_pem"], source_code=source
    )
    assert result["valid"] is False
    assert result["signature_valid"] is False


def test_offline_verification_requires_explicit_trusted_key():
    _pair, _source, bundle = _bundle()
    result = verify_offline_passport(bundle, trusted_public_key_pem="not a PEM key")
    assert result["valid"] is False
    assert result["signature_valid"] is False
