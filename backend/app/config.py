from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: str = "development"
    database_url: str = "sqlite:///./code_passport.db"
    cors_origins: str = "http://localhost:3000"
    auth_secret_key: str = "local-development-only-change-this-secret-before-deployment"
    auth_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    if settings.auth_algorithm != "HS256":\n        raise RuntimeError("Only HS256 is supported by the current JWT implementation")\n    if settings.app_env.lower() in {"production", "prod"}:
        if settings.auth_secret_key == "local-development-only-change-this-secret-before-deployment" or len(settings.auth_secret_key) < 32:
            raise RuntimeError("AUTH_SECRET_KEY must be a unique secret of at least 32 characters in production")
        if settings.auth_algorithm != "HS256":
            raise RuntimeError("Only HS256 is currently supported")
    return settings
