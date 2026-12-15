"""Ed25519 key, signing and verification tests."""

import base64
import os
import stat

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crypto.keys import (
    KeyConfigError,
    generate_and_save_keypair,
    generate_keypair,
    load_private_key,
    load_public_key,
    public_key_info,
    sign_bytes,
    verify_bytes,
)


def test_generate_sign_verify():
    pair = generate_keypair()
    private_key = load_private_key(pair["private_key_pem"])
    public_key = load_public_key(pair["public_key_pem"])
    signature = sign_bytes(private_key, b"attestation payload")
    assert len(signature) == 64
    assert verify_bytes(public_key, signature, b"attestation payload")
    assert not verify_bytes(public_key, signature, b"tampered payload")
    other = generate_keypair()
    assert not verify_bytes(load_public_key(other["public_key_pem"]), signature, b"attestation payload")


def test_public_key_info_never_contains_private_key():
    pair = generate_keypair()
    info = public_key_info(load_public_key(pair["public_key_pem"]))
    assert info["algorithm"] == "Ed25519"
    assert info["key_id"] == pair["key_id"]
    assert "PRIVATE" not in info["public_key_pem"].upper()
    assert "private" not in info
    assert pair["private_key_pem"] not in str(info)


def test_key_file_saved_with_restricted_permissions(tmp_path):
    private_path = tmp_path / "keys" / "private.pem"
    public_path = tmp_path / "keys" / "public.pem"
    info = generate_and_save_keypair(private_path, public_path)
    mode = stat.S_IMODE(os.stat(private_path).st_mode)
    assert mode == 0o600
    assert private_path.read_text().startswith("-----BEGIN PRIVATE KEY-----")
    assert load_private_key(path=private_path).public_key() is not None
    assert info["key_id"]


def test_load_key_from_environment(monkeypatch):
    pair = generate_keypair()
    monkeypatch.setenv("PASSPORT_PRIVATE_KEY", pair["private_key_pem"])
    monkeypatch.setenv("PASSPORT_PUBLIC_KEY", pair["public_key_pem"])
    private_key = load_private_key()
    public_key = load_public_key()
    signature = sign_bytes(private_key, b"data")
    assert verify_bytes(public_key, signature, b"data")


def test_load_key_from_base64_env(monkeypatch):
    pair = generate_keypair()
    b64 = base64.b64encode(pair["private_key_pem"].encode()).decode()
    monkeypatch.setenv("PASSPORT_PRIVATE_KEY", b64)
    assert isinstance(load_private_key(), Ed25519PrivateKey)


def test_missing_key_raises(monkeypatch):
    monkeypatch.delenv("PASSPORT_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("PASSPORT_PRIVATE_KEY_PATH", raising=False)
    with pytest.raises(KeyConfigError):
        load_private_key()


def test_public_key_derived_from_private_when_public_missing(monkeypatch):
    pair = generate_keypair()
    monkeypatch.setenv("PASSPORT_PRIVATE_KEY", pair["private_key_pem"])
    monkeypatch.delenv("PASSPORT_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("PASSPORT_PUBLIC_KEY_PATH", raising=False)
    public_key = load_public_key()
    assert public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) == load_public_key(pair["public_key_pem"]).public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
