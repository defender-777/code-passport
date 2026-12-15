"""SHA-256 hashing tests."""

from crypto.hashing import (
    compute_hashes,
    detect_modification,
    hash_content,
    hash_metadata,
    verify_hash,
)


def test_hash_content_known_vector():
    # SHA-256("hello") is a well-known test vector.
    assert hash_content("hello") == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )
    assert hash_content(b"hello") == hash_content("hello")


def test_hash_metadata_is_order_independent():
    a = hash_metadata({"b": 2, "a": 1})
    b = hash_metadata({"a": 1, "b": 2})
    assert a == b
    assert len(a) == 64


def test_verify_hash_detects_tampering():
    code = "print('hello')"
    digest = hash_content(code)
    assert verify_hash(code, digest)
    assert verify_hash(code, "sha256:" + digest)
    assert not verify_hash(code + "\n# injected", digest)
    assert not verify_hash(code, "0" * 64)


def test_detect_modification():
    original = "def add(a, b):\n    return a + b\n"
    changed = "def add(a, b):\n    return a - b\n"
    same = detect_modification(original, original)
    assert same["modified"] is False
    diff = detect_modification(original, changed, expected_hash=hash_content(original))
    assert diff["modified"] is True
    assert diff["tampered"] is True
    assert diff["matches_expected"] is False


def test_compute_hashes():
    result = compute_hashes("x = 1\n", {"name": "demo"})
    assert result["algorithm"] == "sha256"
    assert len(result["content_hash"]) == 64
    assert len(result["metadata_hash"]) == 64
