import secrets
from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import Field
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from crypto.rekor_proof import RekorProofError, rekor_public_key_fingerprint


_SIGSTORE_REKOR_KEY_ID = "wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0="


class Settings(BaseSettings):
    app_env: str = "development"
    database_url: str = "sqlite:///./code_passport.db"
    cors_origins: str = "http://localhost:3000"
    rekor_enabled: bool = False
    rekor_url: str = "https://rekor.sigstore.dev"
    rekor_public_key: str | None = None
    rekor_origin: str = "rekor.sigstore.dev"
    rekor_timeout: float = Field(default=30, gt=0, le=120)
    openrouter_api_key: str | None = None
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    openrouter_model: str = "openrouter/free"
    auth_secret_key: str | None = None
    auth_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=30, gt=0, le=30)

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    @model_validator(mode="after")
    def validate_rekor_configuration(self) -> "Settings":
        if self.rekor_public_key:
            try:
                fingerprint = rekor_public_key_fingerprint(self.rekor_public_key)
            except RekorProofError as exc:
                raise ValueError(str(exc)) from exc
            if self.rekor_url.rstrip("/") == "https://rekor.sigstore.dev":
                if fingerprint["key_id"] != _SIGSTORE_REKOR_KEY_ID:
                    raise ValueError(
                        "REKOR_PUBLIC_KEY does not match Sigstore's independently "
                        "published TUF key ID; refusing an untrusted checkpoint key"
                    )
        if (
            self.rekor_origin.startswith(("http://", "https://"))
            or "/" in self.rekor_origin
        ):
            raise ValueError(
                "REKOR_ORIGIN must be the checkpoint origin host, without a URL scheme"
            )
        if not self.rekor_origin.strip():
            raise ValueError("REKOR_ORIGIN must not be empty")
        expected_host = urlsplit(self.rekor_url).hostname
        if not expected_host or self.rekor_origin != expected_host:
            raise ValueError("REKOR_ORIGIN must exactly match the REKOR_URL host")
        return self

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
