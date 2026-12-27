from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.config import Settings
from crypto.rekor_proof import rekor_public_key_fingerprint


SIGSTORE_REKOR_PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----
"""
SIGSTORE_REKOR_KEY_ID = "wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0="


def test_public_rekor_defaults_and_independently_published_key_fingerprint():
    settings = Settings(
        _env_file=None,
        rekor_public_key=SIGSTORE_REKOR_PUBLIC_KEY,
    )
    assert settings.rekor_enabled is False
    assert settings.rekor_url == "https://rekor.sigstore.dev"
    assert settings.rekor_origin == "rekor.sigstore.dev"
    assert settings.rekor_timeout == 30
    assert rekor_public_key_fingerprint(SIGSTORE_REKOR_PUBLIC_KEY)["key_id"] == (
        SIGSTORE_REKOR_KEY_ID
    )


def test_official_rekor_url_rejects_a_different_trust_anchor():
    other_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    other_pem = other_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    with pytest.raises(ValueError, match="does not match Sigstore's independently"):
        Settings(_env_file=None, rekor_public_key=other_pem)


def test_rekor_configuration_rejects_malformed_key_and_url_origin():
    with pytest.raises(ValueError, match="invalid Rekor public-key PEM"):
        Settings(_env_file=None, rekor_public_key="not a pem key")
    with pytest.raises(ValueError, match="without a URL scheme"):
        Settings(_env_file=None, rekor_origin="https://rekor.sigstore.dev")
    with pytest.raises(ValueError, match="must exactly match the REKOR_URL host"):
        Settings(_env_file=None, rekor_origin="another.rekor.test")
