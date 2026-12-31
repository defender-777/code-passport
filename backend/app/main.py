import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import Depends, FastAPI
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.cors import CORSMiddleware

from app.api.admin_routes import router as admin_router
from app.api.attribution_routes import router as attribution_router
from app.api.auth_routes import router as auth_router
from app.api.development_routes import router as development_router
from app.api.investigation_routes import router as investigation_router
from app.api.passport_routes import router as passport_router
from app.api.scorecard_routes import router as scorecard_router
from app.api.routes import router
from app.api.verification_routes import router as verification_router
from app.config import get_settings
from app.db import SessionLocal, get_db
from app.errors import install_error_handlers
from app.schemas import ApiResponse, HealthRead
from app.services.generation import (
    GenerationService,
    OpenRouterGenerationService,
    UnconfiguredGenerationService,
)
from app.services.provenance import Ed25519RekorProvenanceService, ProvenanceService

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
)
logger = logging.getLogger(__name__)


def create_app(
    generation_service: GenerationService | None = None,
    provenance_service: ProvenanceService | None = None,
) -> FastAPI:
    settings = get_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield

    application = FastAPI(
        title="Code Passport API",
        description="API for code artifact provenance and passport records.",
        version="0.1.0",
        lifespan=lifespan,
    )
    openrouter_api_key = (settings.openrouter_api_key or "").strip()
    configured_generation_service = (
        OpenRouterGenerationService(
            api_key=openrouter_api_key,
            base_url=settings.openrouter_base_url,
            default_model=settings.openrouter_model,
        )
        if openrouter_api_key
        else UnconfiguredGenerationService()
    )
    application.state.generation_service = (
        generation_service or configured_generation_service
    )
    application.state.provenance_service = (
        provenance_service
        or Ed25519RekorProvenanceService(
            session_factory=SessionLocal,
            rekor_enabled=settings.rekor_enabled,
            rekor_url=settings.rekor_url,
            trusted_rekor_public_key=settings.rekor_public_key,
            rekor_origin=settings.rekor_origin,
            rekor_timeout=settings.rekor_timeout,
        )
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    install_error_handlers(application)
    application.include_router(admin_router)
    application.include_router(auth_router)
    application.include_router(development_router)
    application.include_router(attribution_router)

    application.include_router(investigation_router)
    application.include_router(passport_router)
    application.include_router(scorecard_router)
    application.include_router(verification_router)
    application.include_router(router)

    @application.get("/health", response_model=ApiResponse[HealthRead], tags=["health"])
    def health(db: Session = Depends(get_db)) -> ApiResponse[HealthRead]:
        try:
            db.execute(text("SELECT 1"))
        except SQLAlchemyError as exc:
            logger.exception("Database health check failed", exc_info=exc)
            raise StarletteHTTPException(
                status_code=503, detail="Database unavailable"
            ) from exc
        return ApiResponse(data=HealthRead(status="ok", database="ok"))

    return application


app = create_app()
