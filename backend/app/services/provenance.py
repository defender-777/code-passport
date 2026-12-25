from __future__ import annotations

import asyncio
import base64
import json
import os
from dataclasses import dataclass
from typing import Protocol

from app.models import CodeArtifact


@dataclass(frozen=True)
class AttestationResult:
    predicate_type: str
    statement: dict
    dsse_envelope: dict
    signature: str
    rekor_log_index: int | None
    rekor_uuid: str | None = None
    rekor_integrated_time: int | None = None
    rekor_log_id: str | None = None
    rekor_entry_url: str | None = None
    rekor_inclusion_proof: dict | None = None
    rekor_verified: bool = False


class ProvenanceUnavailableError(RuntimeError):
    pass


class ProvenanceService(Protocol):
    async def create_attestation(self, artifact: CodeArtifact) -> AttestationResult: ...


class UnconfiguredProvenanceService:
    async def create_attestation(self, artifact: CodeArtifact) -> AttestationResult:
        raise ProvenanceUnavailableError("Provenance signing is not configured.")


class Ed25519RekorProvenanceService:
    """Signs in-toto statements with the configured Ed25519 identity and publishes DSSE."""

    def __init__(
        self,
        *,
        rekor_enabled: bool | None = None,
        rekor_url: str | None = None,
        trusted_rekor_public_key: str | None = None,
        rekor_origin: str | None = None,
    ):
        self.rekor_enabled = (
            os.getenv("REKOR_ENABLED", "false").lower() in {"1", "true", "yes", "on"}
            if rekor_enabled is None
            else rekor_enabled
        )
        self.rekor_url = rekor_url or os.getenv(
            "REKOR_URL", "https://rekor.sigstore.dev"
        )
        self.trusted_rekor_public_key = trusted_rekor_public_key or os.getenv(
            "REKOR_PUBLIC_KEY"
        )
        self.rekor_origin = rekor_origin or os.getenv("REKOR_ORIGIN")

    async def create_attestation(self, artifact: CodeArtifact) -> AttestationResult:
        try:
            if artifact.approval_status != "approved" or artifact.owner_id is None:
                raise ProvenanceUnavailableError(
                    "Independent approval and verified ownership are required before signing."
                )
            from agent.passport_service import create_attestation
            from crypto.intoto import PREDICATE_TYPE
            from crypto.rekor import RekorClient
            from crypto.rekor_proof import RekorProofError, verify_rekor_inclusion

            authorship = artifact.authorship_type.upper()
            if authorship not in {
                "HUMAN_ONLY",
                "AI_ASSISTED",
                "AI_AUTONOMOUS",
                "INCONCLUSIVE",
            }:
                raise ValueError("Unsupported authorship scenario")
            signed = await asyncio.to_thread(
                create_attestation,
                artifact.source_code,
                artifact_name=artifact.passport_id,
                authorship_scenario=authorship,
                human_author=artifact.human_author,
                model_metadata={
                    "used": bool(artifact.ai_model),
                    "model": artifact.ai_model,
                },
                prompt_hash=artifact.prompt_hash,
                approval={
                    "required": True,
                    "approved": True,
                    "status": artifact.approval_status.upper(),
                },
                artifact_metadata={
                    "language": artifact.language,
                    "artifact_id": str(artifact.id),
                    # Intake origin is server-derived. It does not assert authorship.
                    "source_origin": (
                        "server_generated"
                        if artifact.generation_record_id is not None
                        else "user_submitted"
                    ),
                },
            )
            if not signed.get("ok"):
                raise ProvenanceUnavailableError(signed.get("error", "Signing failed"))
            envelope = signed["envelope"]
            statement = signed["statement"]
            public_pem = signed["public_key_pem"]
            rekor_data = {}
            verified = False
            if self.rekor_enabled:
                client = RekorClient(base_url=self.rekor_url, enabled=True)
                rekor_data = await asyncio.to_thread(
                    client.submit_attestation, envelope, public_pem
                )
                if rekor_data.get("ok"):
                    raw = rekor_data.get("raw") or {}
                    entry = raw.get(rekor_data.get("uuid"), {})
                    verification = entry.get("verification") or {}
                    inclusion = verification.get("inclusionProof")
                    canonical_body = entry.get("body")
                    proof = None
                    if isinstance(inclusion, dict):
                        proof = {
                            "logIndex": inclusion.get("logIndex"),
                            "treeSize": inclusion.get("treeSize"),
                            "rootHash": inclusion.get("rootHash"),
                            "hashes": inclusion.get("hashes", []),
                            "checkpoint": inclusion.get("checkpoint"),
                        }
                        if isinstance(canonical_body, str):
                            proof["canonicalized_entry_b64"] = canonical_body
                    if (
                        proof
                        and isinstance(canonical_body, str)
                        and self.trusted_rekor_public_key
                    ):
                        try:
                            canonicalized = base64.b64decode(
                                canonical_body, validate=True
                            )
                            verify_rekor_inclusion(
                                canonicalized_entry=canonicalized,
                                inclusion_proof=proof,
                                trusted_log_public_key_pem=self.trusted_rekor_public_key,
                                expected_origin=self.rekor_origin,
                            )
                            verified = True
                        except (RekorProofError, ValueError, TypeError):
                            verified = False
                    rekor_data["inclusion_proof"] = proof
                    rekor_data["verified"] = verified
            return AttestationResult(
                predicate_type=statement.get("predicateType", PREDICATE_TYPE),
                statement=statement,
                dsse_envelope=envelope,
                signature=json.dumps(envelope.get("signatures", []), sort_keys=True),
                rekor_log_index=rekor_data.get("log_index"),
                rekor_uuid=rekor_data.get("uuid"),
                rekor_integrated_time=rekor_data.get("integrated_time"),
                rekor_log_id=rekor_data.get("log_id"),
                rekor_entry_url=rekor_data.get("entry_url"),
                rekor_inclusion_proof=rekor_data.get("inclusion_proof"),
                rekor_verified=verified,
            )
        except ProvenanceUnavailableError:
            raise
        except Exception as exc:
            raise ProvenanceUnavailableError(
                f"Passport signing/publication failed: {exc}"
            ) from exc
