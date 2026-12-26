"""Independent verification of Git object evidence without trusting client claims.

The backend parses raw Git objects submitted as evidence and re-derives every
object identifier itself. Client-supplied hashes, commit metadata or blob
identifiers are never trusted: they are only used to locate data that is then
hashed and parsed here.

Supported object formats: SHA-1 repositories (default) and SHA-256
repositories (``extensions.objectformat=sha256``).
"""

from __future__ import annotations

import hashlib
import zlib
from typing import Any


class GitBindingError(ValueError):
    """Git object evidence is invalid, incomplete or inconsistent."""


HASH_LENGTHS = {"sha1": 40, "sha256": 64}


def repo_hash_algorithm(config_text: str | None, commit_sha: str) -> str:
    """Detect the repository object format from config or commit SHA length."""
    if config_text:
        for line in config_text.splitlines():
            stripped = line.strip().lower()
            if stripped.startswith("objectformat"):
                _, _, value = stripped.partition("=")
                value = value.strip()
                if value in HASH_LENGTHS:
                    return value
    for algorithm, length in HASH_LENGTHS.items():
        if len(commit_sha) == length:
            return algorithm
    raise GitBindingError("commit SHA length does not match a known object format")


def hash_object(object_type: str, data: bytes, algorithm: str) -> str:
    """Compute the Git object identifier for an object."""
    header = f"{object_type} {len(data)}".encode("ascii") + b"\x00"
    hasher = hashlib.new(algorithm)
    hasher.update(header + data)
    return hasher.hexdigest()


def decode_loose_object(raw: bytes, algorithm: str) -> tuple[str, bytes]:
    """Decode a zlib-compressed loose Git object and validate its header."""
    try:
        data = zlib.decompress(raw)
    except zlib.error as exc:
        raise GitBindingError(f"object is not valid zlib data: {exc}") from exc
    nul = data.find(b"\x00")
    if nul < 0:
        raise GitBindingError("object header is missing a NUL separator")
    header = data[:nul]
    try:
        header_text = header.decode("ascii")
        object_type, size_text = header_text.split(" ", 1)
        size = int(size_text)
    except (UnicodeDecodeError, ValueError) as exc:
        raise GitBindingError(f"object header is malformed: {exc}") from exc
    body = data[nul + 1 :]
    if size != len(body):
        raise GitBindingError("object header size does not match the object body")
    if object_type not in {"commit", "tree", "blob", "tag"}:
        raise GitBindingError(f"unsupported object type: {object_type}")
    return object_type, body


def verify_object(
    raw: bytes,
    *,
    expected_type: str,
    expected_oid: str | None,
    algorithm: str,
) -> tuple[str, bytes]:
    """Decode a loose object and verify its type and identifier by re-hashing."""
    object_type, body = decode_loose_object(raw, algorithm)
    if object_type != expected_type:
        raise GitBindingError(f"object is a {object_type}, expected {expected_type}")
    oid = hash_object(object_type, body, algorithm)
    if expected_oid is not None and oid != expected_oid.lower():
        raise GitBindingError(
            f"{expected_type} object hash mismatch: computed {oid}, claimed {expected_oid}"
        )
    return oid, body


def parse_tree(body: bytes, algorithm: str) -> dict[str, tuple[str, str]]:
    """Parse a raw tree object into {name: (mode, oid)}."""
    oid_length = HASH_LENGTHS[algorithm] // 2
    entries: dict[str, tuple[str, str]] = {}
    offset = 0
    while offset < len(body):
        space = body.find(b" ", offset)
        nul = body.find(b"\x00", space + 1)
        if space < 0 or nul < 0 or nul + 1 + oid_length > len(body):
            raise GitBindingError("tree object entry is truncated")
        mode = body[offset:space].decode("ascii", errors="replace")
        name = body[space + 1 : nul].decode("utf-8", errors="replace")
        oid = body[nul + 1 : nul + 1 + oid_length].hex()
        entries[name] = (mode, oid)
        offset = nul + 1 + oid_length
    return entries


def normalize_repo_path(file_path: str) -> str:
    """Normalize a repository-relative path and reject traversal attempts."""
    if not file_path or not file_path.strip():
        raise GitBindingError("file path is empty")
    path = file_path.replace("\\", "/").lstrip("/")
    parts: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise GitBindingError("file path must not traverse outside the repository")
        parts.append(part)
    if not parts:
        raise GitBindingError("file path resolves to the repository root")
    return "/".join(parts)


def resolve_blob_in_trees(
    *,
    root_tree_oid: str,
    root_tree_body: bytes,
    subtrees: dict[str, bytes],
    file_path: str,
    algorithm: str,
) -> tuple[str, bytes]:
    """Walk root tree (plus submitted subtree objects) to resolve one file path.

    Every tree object is re-hashed to confirm it matches the identifier it was
    referenced by. Only path components actually needed are supplied, so
    unrelated repository content is never required.
    """
    parts = normalize_repo_path(file_path).split("/")
    current_entries = parse_tree(root_tree_body, algorithm)
    for depth, part in enumerate(parts):
        entry = current_entries.get(part)
        if entry is None:
            raise GitBindingError(
                f"path component '{part}' is not present in its parent tree"
            )
        mode, oid = entry
        is_leaf = depth == len(parts) - 1
        if is_leaf:
            if mode in ("40000", "040000"):
                raise GitBindingError("artifact path resolves to a tree, not a blob")
            return oid, b""
        # Intermediate component must be a directory tree.
        if mode not in ("40000", "040000"):
            raise GitBindingError(
                f"path component '{part}' is not a directory in the commit tree"
            )
        raw = subtrees.get(oid)
        if raw is None:
            raise GitBindingError(
                f"tree object {oid} for path component '{part}' was not submitted"
            )
        verified_oid, tree_body = verify_object(
            raw, expected_type="tree", expected_oid=oid, algorithm=algorithm
        )
        del verified_oid
        current_entries = parse_tree(tree_body, algorithm)
    raise GitBindingError("path could not be resolved to a blob")


def parse_commit_tree_oid(commit_body: bytes) -> str:
    """Extract the tree identifier from a commit object body."""
    for line in commit_body.split(b"\n"):
        if line.startswith(b"tree "):
            tree = line[5:].strip().decode("ascii", errors="replace")
            if not tree or len(tree) not in HASH_LENGTHS.values():
                raise GitBindingError("commit tree identifier is malformed")
            return tree
        if not line:
            break
    raise GitBindingError("commit object does not reference a tree")


def verify_commit_binding(
    *,
    commit_object: bytes,
    tree_objects: dict[str, bytes],
    blob_object: bytes,
    claimed_commit_sha: str,
    file_path: str,
    claimed_blob_oid: str | None = None,
    repository_config: str | None = None,
) -> dict[str, Any]:
    """Verify a full commit-to-blob binding from raw Git objects.

    Every identifier is recomputed here. Returns verified evidence including
    the artifact-agnostic binding facts (commit, tree, blob, path). Raises
    :class:`GitBindingError` when any check fails.
    """
    algorithm = repo_hash_algorithm(repository_config, claimed_commit_sha)
    commit_oid, commit_body = verify_object(
        commit_object,
        expected_type="commit",
        expected_oid=claimed_commit_sha,
        algorithm=algorithm,
    )
    root_tree_oid = parse_commit_tree_oid(commit_body)
    root_tree_raw = tree_objects.get(root_tree_oid)
    if root_tree_raw is None:
        raise GitBindingError("root tree object was not submitted")
    _, root_tree_body = verify_object(
        root_tree_raw,
        expected_type="tree",
        expected_oid=root_tree_oid,
        algorithm=algorithm,
    )
    normalized_path = normalize_repo_path(file_path)
    if "/" in normalized_path:
        blob_oid, _ = resolve_blob_in_trees(
            root_tree_oid=root_tree_oid,
            root_tree_body=root_tree_body,
            subtrees=tree_objects,
            file_path=normalized_path,
            algorithm=algorithm,
        )
    else:
        entries = parse_tree(root_tree_body, algorithm)
        entry = entries.get(normalized_path)
        if entry is None:
            raise GitBindingError("file is not present in the commit tree")
        blob_oid = entry[1]
    if claimed_blob_oid and blob_oid != claimed_blob_oid.lower():
        raise GitBindingError(
            f"blob identifier mismatch: tree references {blob_oid}, claimed {claimed_blob_oid}"
        )
    blob_oid_verified, _ = verify_object(
        blob_object, expected_type="blob", expected_oid=blob_oid, algorithm=algorithm
    )
    return {
        "object_format": algorithm,
        "commit_sha": commit_oid,
        "tree_sha": root_tree_oid,
        "file_path": normalized_path,
        "blob_sha": blob_oid_verified,
    }
