"""Ed25519 key management, signing and verification.

Private keys are never returned in public/API-facing dictionaries.
"""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class KeyConfigError(RuntimeError):
    """Raised when a signing/verification key cannot be loaded."""


def _raw_public_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def public_key_id(public_key: Ed25519PublicKey) -> str:
    """Stable key id: SHA-256 fingerprint of the raw Ed25519 public key."""
    return hashlib.sha256(_raw_public_bytes(public_key)).hexdigest()


def public_key_pem(public_key: Ed25519PublicKey) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def private_key_pem(private_key: Ed25519PrivateKey) -> str:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def generate_keypair() -> dict[str, str]:
    """Generate a new Ed25519 keypair.

    NOTE: the returned dict contains the private key and is for internal
    storage only. Use public_key_info() for anything sent to a caller.
    """
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return {
        "private_key_pem": private_key_pem(private_key),
        "public_key_pem": public_key_pem(public_key),
        "key_id": public_key_id(public_key),
    }


def save_keypair(
    pair: dict[str, str],
    private_key_path: str | Path,
    public_key_path: str | Path,
) -> None:
    """Write a keypair to disk, restricting the private key file to 0600."""
    private_path = Path(private_key_path)
    public_path = Path(public_key_path)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_text(pair["private_key_pem"], encoding="utf-8")
    os.chmod(private_path, 0o600)
    public_path.write_text(pair["public_key_pem"], encoding="utf-8")


def generate_and_save_keypair(
    private_key_path: str | Path,
    public_key_path: str | Path,
) -> dict[str, str]:
    pair = generate_keypair()
    save_keypair(pair, private_key_path, public_key_path)
    return {
        "key_id": pair["key_id"],
        "public_key_pem": pair["public_key_pem"],
        "private_key_path": str(private_key_path),
        "public_key_path": str(public_key_path),
    }


def _decode_key_material(value: str) -> bytes:
    value = value.strip()
    if value.startswith("-----BEGIN"):
        return value.encode("utf-8")
    # Accept base64-encoded PEM as used by many secret managers.
    try:
        decoded = base64.b64decode(value, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise KeyConfigError("Key material is neither PEM nor valid base64") from exc
    return decoded


def load_private_key(
    private_key: str | bytes | None = None,
    path: str | Path | None = None,
) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a value, a path, or environment config.

    Resolution order: explicit value -> explicit path -> PASSPORT_PRIVATE_KEY
    -> PASSPORT_PRIVATE_KEY_PATH.
    """
    raw: bytes | None = None
    if private_key is not None:
        raw = _decode_key_material(
            private_key.decode("utf-8") if isinstance(private_key, bytes) else private_key
        )
    elif path is not None:
        raw = Path(path).read_bytes()
    else:
        env_value = os.getenv("PASSPORT_PRIVATE_KEY")
        env_path = os.getenv("PASSPORT_PRIVATE_KEY_PATH")
        if env_value:
            raw = _decode_key_material(env_value)
        elif env_path and Path(env_path).exists():
            raw = Path(env_path).read_bytes()

    if raw is None:
        raise KeyConfigError(
            "No Ed25519 private key configured (set PASSPORT_PRIVATE_KEY or "
            "PASSPORT_PRIVATE_KEY_PATH or pass a key directly)"
        )
    try:
        key = serialization.load_pem_private_key(raw, password=None)
    except Exception as exc:  # noqa: BLE001
        raise KeyConfigError(f"Invalid Ed25519 private key: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise KeyConfigError("Configured private key is not an Ed25519 key")
    return key


def load_public_key(
    public_key: str | bytes | None = None,
    path: str | Path | None = None,
) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a value, a path, or environment config.

    If only a private key is configured, the public key is derived from it.
    """
    raw: bytes | None = None
    if public_key is not None:
        raw = _decode_key_material(
            public_key.decode("utf-8") if isinstance(public_key, bytes) else public_key
        )
    elif path is not None:
        raw = Path(path).read_bytes()
    else:
        env_value = os.getenv("PASSPORT_PUBLIC_KEY")
        env_path = os.getenv("PASSPORT_PUBLIC_KEY_PATH")
        if env_value:
            raw = _decode_key_material(env_value)
        elif env_path and Path(env_path).exists():
            raw = Path(env_path).read_bytes()
        else:
            try:
                return load_private_key().public_key()
            except KeyConfigError:
                raw = None

    if raw is None:
        raise KeyConfigError(
            "No Ed25519 public key configured (set PASSPORT_PUBLIC_KEY or "
            "PASSPORT_PUBLIC_KEY_PATH or pass a key directly)"
        )
    try:
        key = serialization.load_pem_public_key(raw)
    except Exception as exc:  # noqa: BLE001
        raise KeyConfigError(f"Invalid Ed25519 public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise KeyConfigError("Configured public key is not an Ed25519 key")
    return key


def public_key_info(public_key: Ed25519PublicKey) -> dict[str, Any]:
    """Public, API-safe key description (never includes private material)."""
    raw = _raw_public_bytes(public_key)
    return {
        "key_id": public_key_id(public_key),
        "algorithm": "Ed25519",
        "public_key_pem": public_key_pem(public_key),
        "public_key_b64": base64.b64encode(raw).decode("ascii"),
    }


def sign_bytes(private_key: Ed25519PrivateKey, data: bytes) -> bytes:
    """Sign raw bytes with Ed25519 and return the 64-byte signature."""
    return private_key.sign(data)


def verify_bytes(
    public_key: Ed25519PublicKey,
    signature: bytes,
    data: bytes,
) -> bool:
    """Verify an Ed25519 signature over raw bytes."""
    try:
        public_key.verify(signature, data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
