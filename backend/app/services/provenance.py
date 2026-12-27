from __future__ import annotations

import asyncio
import base64
import json
import os
from dataclasses import dataclass
from typing import Protocol

from app.models import CodeArtifact, GenerationRecord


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
    rekor_status: str = "rekor_not_configured"


class ProvenanceUnavailableError(RuntimeError):
    pass


class ProvenanceService(Protocol):
    async def create_attestation(
        self, artifact: CodeArtifact, git_evidence: dict | None = None
    ) -> AttestationResult: ...


class UnconfiguredProvenanceService:
    async def create_attestation(
        self, artifact: CodeArtifact, git_evidence: dict | None = None
    ) -> AttestationResult:
        raise ProvenanceUnavailableError("Provenance signing is not configured.")


class Ed25519RekorProvenanceService:
    """Signs in-toto statements with the configured Ed25519 identity and publishes DSSE."""

    def __init__(
        self,
        *,
        session_factory=None,
        rekor_enabled: bool | None = None,
        rekor_url: str | None = None,
        trusted_rekor_public_key: str | None = None,
        rekor_origin: str | None = None,
        rekor_timeout: float | None = None,
    ):
        # Optional DB session factory used to load the trusted, server-owned
        # GenerationRecord for provenance. Wired in app.main; when absent the
        # artifact's server-copied columns are used (they are only ever
        # populated from the GenerationRecord at artifact creation).
        self._session_factory = session_factory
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
        self.rekor_timeout = rekor_timeout or float(os.getenv("REKOR_TIMEOUT", "30"))

    def _trusted_model_metadata(self, artifact: CodeArtifact) -> dict:
        """Build model metadata exclusively from server-owned records.

        The GenerationRecord is reloaded and re-validated (ownership + content
        hash) at signing time; client input is never consulted. When no
        generation record exists (user-submitted artifact) the result is an
        explicitly untrusted/empty claim that the provenance officer redacts
        for INCONCLUSIVE artifacts.
        """
        if artifact.generation_record_id is None:
            return {"used": False, "model": None}
        generation: GenerationRecord | None = None
        if self._session_factory is not None:
            with self._session_factory() as db:
                generation = db.get(GenerationRecord, artifact.generation_record_id)
                if generation is not None:
                    # Detach the values we need before the session closes.
                    generation = GenerationRecord(
                        id=generation.id,
                        owner_id=generation.owner_id,
                        ai_model=generation.ai_model,
                        requested_model=generation.requested_model,
                        provider=generation.provider,
                        provider_response_id=generation.provider_response_id,
                        temperature=generation.temperature,
                        usage=generation.usage,
                        finish_reason=generation.finish_reason,
                        provider_metadata=generation.provider_metadata,
                        generation_timestamp=generation.generation_timestamp,
                        prompt_hash=generation.prompt_hash,
                        content_hash=generation.content_hash,
                    )
        if generation is None:
            # Fall back to the artifact's server-copied columns (populated
            # only from the GenerationRecord at creation time).
            return {
                "used": bool(artifact.ai_model),
                "model": artifact.ai_model,
                "requested_model": None,
                "generation_id": str(artifact.generation_record_id),
                "prompt_hash": artifact.prompt_hash,
                "attribution_type": "provider_reported",
                "server_generated": True,
            }
        if (
            generation.owner_id != artifact.owner_id
            or generation.content_hash != artifact.content_hash
        ):
            raise ProvenanceUnavailableError(
                "Generation record does not match the artifact; "
                "refusing to sign inconsistent model provenance."
            )
        return {
            "used": generation.ai_model is not None,
            "model": generation.ai_model,
            "provider": generation.provider,
            "requested_model": generation.requested_model,
            "generation_id": str(generation.id),
            "provider_response_id": generation.provider_response_id,
            "prompt_hash": generation.prompt_hash,
            "temperature": generation.temperature,
            "generation_timestamp": generation.generation_timestamp,
            "usage": generation.usage,
            "attribution_type": "provider_reported",
            "server_generated": True,
        }

    async def create_attestation(
        self, artifact: CodeArtifact, git_evidence: dict | None = None
    ) -> AttestationResult:
        try:
            if artifact.approval_status != "approved" or artifact.owner_id is None:
                raise ProvenanceUnavailableError(
                    "Independent approval and verified ownership are required before signing."
                )
            from agent.passport_service import create_attestation
            from app.services.git_binding import evaluate_git_evidence
            from crypto.dsse import verify_envelope
            from crypto.intoto import PREDICATE_TYPE
            from crypto.rekor import RekorClient, entry_binds_envelope
            from crypto.rekor_proof import (
                RekorProofError,
                verify_rekor_inclusion,
                verify_signed_checkpoint,
            )
            from cryptography.hazmat.primitives import serialization

            authorship = artifact.authorship_type.upper()
            if authorship not in {
                "HUMAN_ONLY",
                "AI_ASSISTED",
                "AI_AUTONOMOUS",
                "INCONCLUSIVE",
            }:
                raise ValueError("Unsupported authorship scenario")

            model_metadata = self._trusted_model_metadata(artifact)

            # The Git binding is evaluated server-side from raw object bytes and
            # embedded in the statement BEFORE DSSE signing, so the signature
            # covers the repository identity, commit, path, blob and digest.
            git_binding = evaluate_git_evidence(git_evidence, artifact.source_code)

            signed = await asyncio.to_thread(
                create_attestation,
                artifact.source_code,
                artifact_name=artifact.passport_id,
                authorship_scenario=authorship,
                human_author=artifact.human_author,
                model_metadata=model_metadata,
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
                    "git_binding": git_binding,
                },
            )
            if not signed.get("ok"):
                raise ProvenanceUnavailableError(signed.get("error", "Signing failed"))
            envelope = signed["envelope"]
            statement = signed["statement"]
            public_pem = signed["public_key_pem"]
            rekor_data: dict = {}
            verified = False
            status = (
                "rekor_disabled" if not self.rekor_enabled else "rekor_not_configured"
            )
            if self.rekor_enabled:
                try:
                    signer_key = serialization.load_pem_public_key(
                        public_pem.encode("utf-8")
                    )
                    envelope_validation = verify_envelope(envelope, signer_key)
                except Exception as exc:  # noqa: BLE001
                    raise ProvenanceUnavailableError(
                        f"Generated DSSE envelope failed validation: {exc}"
                    ) from exc
                if not envelope_validation.get("valid"):
                    raise ProvenanceUnavailableError(
                        "Generated DSSE envelope failed signature validation: "
                        + str(envelope_validation.get("error"))
                    )

                client = RekorClient(
                    base_url=self.rekor_url,
                    timeout=self.rekor_timeout,
                    enabled=True,
                )
                rekor_data = await asyncio.to_thread(
                    client.submit_attestation, envelope, public_pem
                )
                if not rekor_data.get("ok"):
                    status = "submission_failed"
                else:
                    status = "submission_succeeded_entry_retrieval_pending"
                    fetched = await asyncio.to_thread(
                        client.get_entry, rekor_data.get("uuid")
                    )
                    if not fetched.get("ok"):
                        rekor_data["verification_error"] = fetched.get(
                            "error", "independent entry retrieval failed"
                        )
                        rekor_data["verification_code"] = fetched.get("code")
                    else:
                        rekor_data["log_index"] = fetched.get("log_index")
                        rekor_data["integrated_time"] = fetched.get("integrated_time")
                        rekor_data["log_id"] = fetched.get("log_id")
                        fetched_body = fetched.get("body")
                        binding = entry_binds_envelope(fetched_body, envelope)
                        rekor_data["entry_binding"] = binding
                        if not binding.get("bound"):
                            status = "entry_binding_failed"
                            rekor_data["verification_error"] = binding.get("reason")
                        else:
                            status = "entry_retrieved"
                            record = fetched.get("raw") or {}
                            inclusion = (record.get("verification") or {}).get(
                                "inclusionProof"
                            )
                            canonical_body = record.get("body")
                            proof = None
                            if isinstance(inclusion, dict) and isinstance(
                                canonical_body, str
                            ):
                                proof = {
                                    "logIndex": inclusion.get("logIndex"),
                                    "treeSize": inclusion.get("treeSize"),
                                    "rootHash": inclusion.get("rootHash"),
                                    "hashes": inclusion.get("hashes"),
                                    "checkpoint": inclusion.get("checkpoint"),
                                    "canonicalized_entry_b64": canonical_body,
                                    "entry_binding": binding,
                                }
                                if not self.trusted_rekor_public_key:
                                    rekor_data["verification_error"] = (
                                        "REKOR_PUBLIC_KEY trust anchor is not configured"
                                    )
                                elif not self.rekor_origin:
                                    rekor_data["verification_error"] = (
                                        "REKOR_ORIGIN is not configured"
                                    )
                                else:
                                    try:
                                        checkpoint = verify_signed_checkpoint(
                                            proof.get("checkpoint", ""),
                                            trusted_log_public_key_pem=self.trusted_rekor_public_key,
                                            expected_origin=self.rekor_origin,
                                        )
                                    except RekorProofError as exc:
                                        status = "checkpoint_signature_invalid"
                                        rekor_data["verification_error"] = str(exc)
                                    else:
                                        # The record's logIndex is global across
                                        # Rekor v1 shards; proof.logIndex is local
                                        # to the tree committed by this checkpoint.
                                        # The proof verifier checks that local index
                                        # against the signed tree size and root.
                                        try:
                                            verify_rekor_inclusion(
                                                canonicalized_entry=base64.b64decode(
                                                    canonical_body, validate=True
                                                ),
                                                inclusion_proof=proof,
                                                trusted_log_public_key_pem=self.trusted_rekor_public_key,
                                                expected_origin=self.rekor_origin,
                                            )
                                            verified = True
                                            status = "inclusion_verified"
                                        except (
                                            RekorProofError,
                                            ValueError,
                                            TypeError,
                                        ) as exc:
                                            status = "inclusion_proof_invalid"
                                            rekor_data["verification_error"] = str(exc)
                            else:
                                rekor_data["verification_error"] = (
                                    "retrieved entry has no inclusion proof"
                                )
                            rekor_data["inclusion_proof"] = proof

            evidence = rekor_data.get("inclusion_proof")
            if not isinstance(evidence, dict):
                evidence = {}
            evidence["status"] = status
            if rekor_data.get("entry_binding"):
                evidence["entry_binding"] = rekor_data["entry_binding"]
            if rekor_data.get("verification_error"):
                evidence["verification_error"] = rekor_data["verification_error"]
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
                rekor_inclusion_proof=evidence,
                rekor_verified=verified,
                rekor_status=status,
            )
        except ProvenanceUnavailableError:
            raise
        except Exception as exc:
            raise ProvenanceUnavailableError(
                f"Passport signing/publication failed: {exc}"
            ) from exc
