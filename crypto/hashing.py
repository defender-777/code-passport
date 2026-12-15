"""SHA-256 content and metadata hashing with tamper detection."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def canonical_json(value: Any) -> bytes:
    """Deterministic JSON encoding used for metadata and statement hashing."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _to_bytes(data: str | bytes | bytearray) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise TypeError(f"Expected str or bytes, got {type(data).__name__}")


def hash_content(content: str | bytes | bytearray) -> str:
    """Return the lowercase hex SHA-256 digest of source code / artifact content."""
    return hashlib.sha256(_to_bytes(content)).hexdigest()


def hash_metadata(metadata: dict[str, Any] | list[Any] | None) -> str:
    """Return the SHA-256 digest of artifact metadata using canonical JSON."""
    if metadata is None:
        metadata = {}
    return hashlib.sha256(canonical_json(metadata)).hexdigest()


def hash_file(path: str | Path) -> str:
    """Return the SHA-256 digest of a file on disk."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_hash(content: str | bytes | bytearray, expected_hash: str) -> bool:
    """Return True when content hashes to expected_hash (hex SHA-256)."""
    if not isinstance(expected_hash, str):
        return False
    cleaned = expected_hash.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :]
    return hash_content(content) == cleaned


def detect_modification(
    original_content: str | bytes | bytearray,
    current_content: str | bytes | bytearray,
    expected_hash: str | None = None,
) -> dict[str, Any]:
    """Compare two versions and report whether the artifact was modified.

    If expected_hash is provided (for example the hash recorded in an
    attestation), the current content is also verified against it.
    """
    original_hash = hash_content(original_content)
    current_hash = hash_content(current_content)
    modified = original_hash != current_hash
    result: dict[str, Any] = {
        "modified": modified,
        "original_hash": original_hash,
        "current_hash": current_hash,
        "algorithm": "sha256",
    }
    if expected_hash is not None:
        cleaned = expected_hash.lower().removeprefix("sha256:")
        result["expected_hash"] = cleaned
        result["matches_expected"] = current_hash == cleaned
        result["tampered"] = current_hash != cleaned
    return result


def compute_hashes(content: str | bytes | bytearray, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compute content and optional metadata hashes in one JSON-compatible result."""
    result: dict[str, Any] = {
        "algorithm": "sha256",
        "content_hash": hash_content(content),
    }
    if metadata is not None:
        result["metadata_hash"] = hash_metadata(metadata)
    return result
