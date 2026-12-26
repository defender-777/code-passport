"""Server-side evaluation of client-submitted Git evidence.

Client declarations (commit SHA, repository identity, file path) are never
treated as proof. Raw Git objects submitted alongside the artifact are parsed
and re-hashed independently; only when every check passes is a
``verified_commit_binding`` produced. Otherwise a meaningful, explicitly
unverified status is returned.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from typing import Any

from crypto.git_objects import (
    GitBindingError,
    decode_loose_object,
    hash_object,
    verify_commit_binding,
)

VERIFIED = "verified_commit_binding"
UNCOMMITTED = "uncommitted_working_tree"
UNVERIFIED = "unverified_client_claim"
NOT_TRACKED = "not_git_tracked"
UNAVAILABLE = "binding_unavailable"


def _decode_object(payload: Any, label: str) -> bytes:
    if not isinstance(payload, str) or not payload:
        raise GitBindingError(f"{label} object payload is missing")
    try:
        return base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise GitBindingError(
            f"{label} object payload is not valid base64: {exc}"
        ) from exc


def evaluate_git_evidence(
    evidence: dict[str, Any] | None, artifact_source: str
) -> dict[str, Any]:
    """Evaluate submitted Git evidence against the actual artifact bytes.

    Returns a binding record with a ``status`` field. Verified evidence also
    carries the independently derived commit/tree/blob identifiers and the
    artifact SHA-256, ready for inclusion in the in-toto statement before
    DSSE signing.
    """
    if evidence is None:
        return {"status": UNAVAILABLE}
    if not isinstance(evidence, dict):
        return {"status": UNAVAILABLE, "error": "git evidence must be an object"}

    repository = evidence.get("repository_identifier")
    repository = repository.strip() if isinstance(repository, str) else ""
    if not repository:
        return {"status": UNAVAILABLE, "error": "repository identifier is missing"}
    file_path = evidence.get("file_path")
    file_path = file_path.strip() if isinstance(file_path, str) else ""

    if evidence.get("committed") is False:
        # Explicit client declaration that the artifact is not committed yet.
        # There is nothing to verify: it must never be attributed to HEAD.
        return {
            "status": UNCOMMITTED,
            "repository_identifier": repository,
            "file_path": file_path,
            "commit_sha": None,
            "blob_sha": None,
            "artifact_digest": None,
        }

    artifact_bytes = artifact_source.encode("utf-8")
    artifact_digest = hashlib.sha256(artifact_bytes).hexdigest()
    if not file_path:
        return {"status": UNAVAILABLE, "error": "file path is missing"}
    try:
        commit_object = _decode_object(evidence.get("commit_object"), "commit")
        blob_object = _decode_object(evidence.get("blob_object"), "blob")
        raw_trees = evidence.get("tree_objects")
        tree_objects: dict[str, bytes] = {}
        if isinstance(raw_trees, dict):
            for oid, payload in raw_trees.items():
                if isinstance(oid, str):
                    tree_objects[oid.lower()] = _decode_object(payload, f"tree {oid}")
        verified = verify_commit_binding(
            commit_object=commit_object,
            tree_objects=tree_objects,
            blob_object=blob_object,
            claimed_commit_sha=str(evidence.get("commit_sha") or ""),
            file_path=file_path,
            claimed_blob_oid=(
                str(evidence["blob_sha"]) if evidence.get("blob_sha") else None
            ),
            repository_config=evidence.get("repository_config"),
        )
    except GitBindingError as exc:
        return {
            "status": UNVERIFIED,
            "repository_identifier": repository,
            "error": str(exc),
        }

    # Independent byte comparison: the blob stored in the verified commit tree
    # must be exactly the artifact content submitted for attestation. The blob
    # identifier and type were already re-hashed inside verify_commit_binding.
    _, blob_body = decode_loose_object(blob_object, verified["object_format"])
    if blob_body != artifact_bytes:
        return {
            "status": UNVERIFIED,
            "repository_identifier": repository,
            "error": "committed blob bytes do not match the submitted artifact bytes",
        }

    return {
        "status": VERIFIED,
        **verified,
        "repository_identifier": repository,
        "artifact_digest": artifact_digest,
        "content_hash": hash_object("blob", artifact_bytes, verified["object_format"]),
    }
