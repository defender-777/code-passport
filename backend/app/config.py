import secrets
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: str = "development"
    database_url: str = "sqlite:///./code_passport.db"
    cors_origins: str = "http://localhost:3000"
    rekor_enabled: bool = False
    rekor_url: str = "https://rekor.sigstore.dev"
    rekor_public_key: str | None = None
    rekor_origin: str | None = None
    openrouter_api_key: str | None = None
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    openrouter_model: str = "openai/gpt-4o-mini"
    auth_secret_key: str | None = None
    auth_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=30, gt=0, le=1440)

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    @property
    def cors_origin_list(self) -> list[str]:
        return [
            origin.strip() for origin in self.cors_origins.split(",") if origin.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    if settings.auth_algorithm != "HS256":
        raise RuntimeError("Only HS256 is supported by the current JWT implementation")
    environment = settings.app_env.lower()
    if environment not in {"development", "test", "staging", "production", "prod"}:
        raise RuntimeError("APP_ENV must be development, test, staging, or production")
    if environment in {"production", "prod", "staging"}:
        secret = (settings.auth_secret_key or "").strip()
        placeholder_markers = (
            "replace-with-",
            "change-me",
            "your-secret",
            "placeholder",
        )
        if len(secret) < 32 or any(
            marker in secret.lower() for marker in placeholder_markers
        ):
            raise RuntimeError(
                "AUTH_SECRET_KEY must be a non-placeholder secret of at least 32 characters outside development/test"
            )
        settings.auth_secret_key = secret
    elif not settings.auth_secret_key:
        settings.auth_secret_key = secrets.token_urlsafe(48)
    return settings
