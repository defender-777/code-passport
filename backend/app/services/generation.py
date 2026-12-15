from dataclasses import dataclass
from typing import Protocol

from app.schemas import GenerationRequest


@dataclass(frozen=True)
class GeneratedCode:
    source_code: str
    language: str
    ai_model: str | None


class GenerationService(Protocol):
    async def generate(self, request: GenerationRequest) -> GeneratedCode: ...


class GenerationUnavailableError(RuntimeError):
    pass


class UnconfiguredGenerationService:
    async def generate(self, request: GenerationRequest) -> GeneratedCode:
        raise GenerationUnavailableError(
            "Code generation is not configured; integrate the AI agent service to enable it."
        )
