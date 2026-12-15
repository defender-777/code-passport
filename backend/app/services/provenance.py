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


class ProvenanceUnavailableError(RuntimeError):
    pass


class ProvenanceService(Protocol):
    async def create_attestation(self, artifact: CodeArtifact) -> AttestationResult: ...


class UnconfiguredProvenanceService:
    async def create_attestation(self, artifact: CodeArtifact) -> AttestationResult:
        raise ProvenanceUnavailableError(
            "Provenance signing is not configured; integrate the signing service to enable it."
        )
