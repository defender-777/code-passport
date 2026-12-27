"""in-toto Statement v1 construction and validation.

Spec: https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://code-passport.dev/attestation/provenance/v1"

REQUIRED_PREDICATE_FIELDS = (
    "artifactId",
    "contentHash",
    "authorship",
    "aiModel",
    "promptHash",
    "approval",
    "risk",
    "timestamp",
)

AUTHORSHIP_SCENARIOS = (
    "HUMAN_ONLY",
    "AI_ASSISTED",
    "AI_AUTONOMOUS",
    "INCONCLUSIVE",
)


class StatementError(ValueError):
    """Raised when an in-toto Statement is malformed."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_statement(
    *,
    artifact_name: str,
    content_hash: str,
    authorship_type: str,
    human_author: str | None,
    ai_model: dict[str, Any] | None,
    prompt_hash: str | None,
    approval: dict[str, Any],
    risk: dict[str, Any],
    timestamp: str | None = None,
    artifact_metadata: dict[str, Any] | None = None,
    metadata_hash: str | None = None,
    generation_events: list[dict[str, Any]] | None = None,
    additional: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a standards-compliant in-toto Statement v1 for a code artifact."""
    if not artifact_name:
        raise StatementError("artifact_name is required")
    if not content_hash:
        raise StatementError("content_hash is required")
    if authorship_type not in AUTHORSHIP_SCENARIOS:
        raise StatementError(
            f"authorship_type must be one of {', '.join(AUTHORSHIP_SCENARIOS)}"
        )
    digest = content_hash.lower().removeprefix("sha256:")
    is_inconclusive = authorship_type == "INCONCLUSIVE"

    predicate: dict[str, Any] = {
        "artifactId": artifact_name,
        "contentHash": {"algorithm": "sha256", "value": digest},
        "authorship": {
            "type": authorship_type,
            "declared": not is_inconclusive,
            "humanAuthor": None if is_inconclusive else human_author,
            "generationEvents": generation_events or [],
            "basis": (
                "no_server_verified_origin_evidence"
                if is_inconclusive
                else "declared_authorship_scenario_and_generation_events"
            ),
            "note": (
                "Authorship is inconclusive because no server-verified origin evidence "
                "was available; it is not inferred from code style."
                if is_inconclusive
                else "Authorship is declared by the submitting workflow and recorded "
                "generation events; it is not inferred from code style."
            ),
        },
        "aiModel": ai_model
        or {
            "used": None if is_inconclusive else authorship_type != "HUMAN_ONLY",
            "model": None,
            "provider": None,
            "requestedModel": None,
            "generationId": None,
            "providerResponseId": None,
            "promptHash": None,
            "generationTimestamp": None,
            "temperature": None,
            "usage": None,
            "attributionType": None,
            "raw": {},
        },
        "promptHash": prompt_hash,
        "approval": approval,
        "risk": risk,
        "timestamp": timestamp or utc_now_iso(),
    }
    if artifact_metadata is not None:
        predicate["artifactMetadata"] = artifact_metadata
    if metadata_hash is not None:
        predicate["metadataHash"] = {"algorithm": "sha256", "value": metadata_hash}
    if additional:
        predicate.update(additional)

    return {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": artifact_name,
                "digest": {"sha256": digest},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def validate_statement(statement: dict[str, Any]) -> dict[str, Any]:
    """Validate an in-toto Statement v1 and return it, raising StatementError."""
    if not isinstance(statement, dict):
        raise StatementError("Statement must be a JSON object")
    if statement.get("_type") != STATEMENT_TYPE:
        raise StatementError(f"_type must be {STATEMENT_TYPE}")
    subject = statement.get("subject")
    if not isinstance(subject, list) or not subject:
        raise StatementError("subject must be a non-empty list")
    first = subject[0]
    if not isinstance(first, dict) or not first.get("name"):
        raise StatementError("subject[0].name is required")
    digest = first.get("digest")
    if not isinstance(digest, dict) or not digest.get("sha256"):
        raise StatementError("subject[0].digest.sha256 is required")
    if len(digest["sha256"]) != 64:
        raise StatementError("subject digest sha256 must be 64 hex characters")
    try:
        int(digest["sha256"], 16)
    except ValueError as exc:
        raise StatementError("subject digest sha256 must be hex") from exc

    predicate_type = statement.get("predicateType")
    if not predicate_type:
        raise StatementError("predicateType is required")
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        raise StatementError("predicate must be a JSON object")

    if predicate_type == PREDICATE_TYPE:
        missing = [key for key in REQUIRED_PREDICATE_FIELDS if key not in predicate]
        if missing:
            raise StatementError(f"predicate missing required fields: {missing}")
        content_hash = predicate.get("contentHash", {})
        if isinstance(content_hash, dict):
            value = content_hash.get("value")
            if value and value != digest["sha256"]:
                raise StatementError(
                    "predicate.contentHash does not match subject digest"
                )
        authorship = predicate.get("authorship")
        if isinstance(authorship, dict):
            if authorship.get("type") not in AUTHORSHIP_SCENARIOS:
                raise StatementError("invalid authorship type in predicate")
    return statement
