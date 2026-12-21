from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Annotated
from uuid import UUID

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.models import User

_PASSWORD_ITERATIONS = 600_000
bearer_scheme = HTTPBearer(auto_error=False)


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.b64decode(value + padding, altchars=b"-_", validate=True)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PASSWORD_ITERATIONS
    )
    return (
        f"pbkdf2_sha256\u0024{_PASSWORD_ITERATIONS}"
        f"\u0024{_b64encode(salt)}\u0024{_b64encode(derived)}"
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt, expected = encoded.split("\u0024", 3)
        salt_bytes = _b64decode(salt)
        expected_bytes = _b64decode(expected)
        if (
            algorithm != "pbkdf2_sha256"
            or int(iterations) != _PASSWORD_ITERATIONS
            or len(salt_bytes) != 16
            or len(expected_bytes) != 32
        ):
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt_bytes, _PASSWORD_ITERATIONS
        )
        return hmac.compare_digest(actual, expected_bytes)
    except (ValueError, TypeError, binascii.Error, UnicodeDecodeError):
        return False


def create_access_token(user: User) -> str:
    settings = get_settings()
    if not settings.auth_secret_key:
        raise RuntimeError("Authentication signing key is not configured")
    now = datetime.now(timezone.utc)
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(user.id),
        "iat": int(now.timestamp()),
        "exp": int(
            (now + timedelta(minutes=settings.access_token_expire_minutes)).timestamp()
        ),
        "iss": "code-passport-api",
    }
    encoded_header = _b64encode(json.dumps(header, separators=(",", ":")).encode())
    encoded_payload = _b64encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{encoded_header}.{encoded_payload}"
    signature = hmac.new(
        settings.auth_secret_key.encode(), signing_input.encode(), hashlib.sha256
    ).digest()
    return f"{signing_input}.{_b64encode(signature)}"


def _decode_access_token(token: str) -> UUID:
    settings = get_settings()
    try:
        if not settings.auth_secret_key:
            raise ValueError("Signing key is not configured")
        encoded_header, encoded_payload, encoded_signature = token.split(".")
        signing_input = f"{encoded_header}.{encoded_payload}"
        expected = hmac.new(
            settings.auth_secret_key.encode(), signing_input.encode(), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected, _b64decode(encoded_signature)):
            raise ValueError("Invalid signature")

        header = json.loads(_b64decode(encoded_header))
        payload = json.loads(_b64decode(encoded_payload))
        now = int(datetime.now(timezone.utc).timestamp())
        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise ValueError("Invalid token structure")
        if header != {"alg": "HS256", "typ": "JWT"}:
            raise ValueError("Invalid token header")

        issued_at = payload.get("iat")
        expires_at = payload.get("exp")
        not_before = payload.get("nbf")
        if (
            payload.get("iss") != "code-passport-api"
            or not isinstance(issued_at, int)
            or isinstance(issued_at, bool)
            or not isinstance(expires_at, int)
            or isinstance(expires_at, bool)
            or (
                not_before is not None
                and (
                    not isinstance(not_before, int)
                    or isinstance(not_before, bool)
                    or not_before > now
                )
            )
            or issued_at < 0
            or issued_at > now + 60
            or expires_at <= now
            or expires_at <= issued_at
            or expires_at - issued_at > settings.access_token_expire_minutes * 60 + 1
            or not isinstance(payload.get("sub"), str)
        ):
            raise ValueError("Expired or invalid token")
        return UUID(payload["sub"])
    except (
        ValueError,
        KeyError,
        TypeError,
        OverflowError,
        json.JSONDecodeError,
        binascii.Error,
        UnicodeDecodeError,
    ):
        raise ValueError("Invalid access token") from None


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None:
        raise unauthorized
    try:
        user_id = _decode_access_token(credentials.credentials)
    except ValueError:
        raise unauthorized from None

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise unauthorized
    return user


def require_roles(*roles: str):
    def role_dependency(
        user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return user

    return role_dependency
