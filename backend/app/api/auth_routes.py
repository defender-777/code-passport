from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.models import User
from app.schemas import ApiResponse, AuthToken, LoginRequest, RegisterRequest, UserRead
from app.security import (
    create_access_token,
    get_current_user,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["authentication"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]

# Database roles accepted for each login section of the unified portal. The
# section itself grants nothing: the stored account role is authoritative.
LOGIN_SECTION_ROLES = {
    "owner": {"user"},
    "reviewer": {"reviewer"},
    "admin": {"admin"},
}


@router.get("/me", response_model=ApiResponse[UserRead])
def current_user(user: CurrentUser) -> ApiResponse[UserRead]:
    return ApiResponse(data=UserRead.model_validate(user))


@router.post(
    "/register",
    response_model=ApiResponse[UserRead],
    status_code=status.HTTP_201_CREATED,
)
def register(payload: RegisterRequest, db: DbSession) -> ApiResponse[UserRead]:
    normalized_email = str(payload.email).lower()
    existing = db.scalar(
        select(User).where(
            or_(User.email == normalized_email, User.username == payload.username)
        )
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email or username is already registered",
        )

    user = User(
        email=normalized_email,
        username=payload.username,
        password_hash=hash_password(payload.password),
        role="user",
        is_active=True,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email or username is already registered",
        ) from None
    db.refresh(user)
    return ApiResponse(data=UserRead.model_validate(user))


@router.post("/login", response_model=ApiResponse[AuthToken])
def login(payload: LoginRequest, db: DbSession) -> ApiResponse[AuthToken]:
    normalized_email = str(payload.email).lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if (
        user is None
        or not user.is_active
        or not user.password_hash
        or not verify_password(payload.password, user.password_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    allowed_roles = (
        LOGIN_SECTION_ROLES[payload.expected_role]
        if payload.expected_role is not None
        else None
    )
    if allowed_roles is not None and user.role not in allowed_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "This account's role does not match the selected login section. "
                "Choose the section for your actual role."
            ),
        )

    token = create_access_token(user)
    return ApiResponse(
        data=AuthToken(
            access_token=token,
            expires_in=get_settings().access_token_expire_minutes * 60,
        )
    )
