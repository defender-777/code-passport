"""Environment-based configuration for the Code Passport modules."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

try:  # python-dotenv is optional at runtime
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # noqa: BLE001
    pass


def _float_env(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def _bool_env(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    openrouter_api_key: str | None = None
    openrouter_model: str = "openai/gpt-4o-mini"
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    openrouter_timeout: float = 60.0
    openrouter_site_url: str | None = None
    openrouter_app_name: str = "Code Passport"
    rekor_url: str = "https://rekor.sigstore.dev"
    rekor_timeout: float = 15.0
    rekor_enabled: bool = True
    private_key_path: str = "keys/private_key.pem"
    public_key_path: str = "keys/public_key.pem"
    auto_generate_keys: bool = True
    approval_policy: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            openrouter_api_key=os.getenv("OPENROUTER_API_KEY") or None,
            openrouter_model=os.getenv("OPENROUTER_MODEL", "openai/gpt-4o-mini"),
            openrouter_base_url=os.getenv(
                "OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"
            ).rstrip("/"),
            openrouter_timeout=_float_env("OPENROUTER_TIMEOUT", 60.0),
            openrouter_site_url=os.getenv("OPENROUTER_SITE_URL") or None,
            openrouter_app_name=os.getenv("OPENROUTER_APP_NAME", "Code Passport"),
            rekor_url=os.getenv("REKOR_URL", "https://rekor.sigstore.dev").rstrip("/"),
            rekor_timeout=_float_env("REKOR_TIMEOUT", 15.0),
            rekor_enabled=_bool_env("REKOR_ENABLED", True),
            private_key_path=os.getenv(
                "PASSPORT_PRIVATE_KEY_PATH", "keys/private_key.pem"
            ),
            public_key_path=os.getenv(
                "PASSPORT_PUBLIC_KEY_PATH", "keys/public_key.pem"
            ),
            auto_generate_keys=_bool_env("PASSPORT_AUTO_GENERATE_KEYS", True),
        )


def get_settings() -> Settings:
    """Read settings fresh from environment variables."""
    return Settings.from_env()
