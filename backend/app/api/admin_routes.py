"""Admin-only user and reviewer management with an append-only role audit.

Every endpoint requires the authenticated principal to hold the database
``admin`` role (enforced server-side by ``require_roles``). The API can grant
and revoke the reviewer role; admin accounts are provisioned exclusively
through the protected local CLI (``app.security_cli``).
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import RoleAuditLog, User
from app.schemas import (
    AdminUserList,
    ApiResponse,
    RoleAuditRead,
    RoleChangeRequest,
    UserAdminRead,
)
from app.security import require_roles

router = APIRouter(prefix="/api/admin", tags=["administration"])
DbSession = Annotated[Session, Depends(get_db)]
Admin = Annotated[User, Depends(require_roles("admin"))]


@router.get("/users", response_model=ApiResponse[AdminUserList])
def list_users(
    _admin: Admin,
    db: DbSession,
    query: Annotated[str, Query(max_length=200)] = "",
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[AdminUserList]:
    statement = select(User).order_by(User.created_at.desc(), User.id)
    count_statement = select(func.count()).select_from(User)
    if query.strip():
        pattern = f"%{query.strip()}%"
        filters = or_(User.email.ilike(pattern), User.username.ilike(pattern))
        statement = statement.where(filters)
        count_statement = count_statement.where(filters)
    total = db.scalar(count_statement) or 0
    users = db.scalars(statement.limit(limit).offset(offset)).all()
    return ApiResponse(
        data=AdminUserList(
            items=[UserAdminRead.model_validate(user) for user in users],
            total=total,
        )
    )


@router.post(
    "/users/{user_id}/role",
    response_model=ApiResponse[UserAdminRead],
)
def change_user_role(
    user_id: UUID,
    payload: RoleChangeRequest,
    db: DbSession,
    admin: Admin,
) -> ApiResponse[UserAdminRead]:
    """Promote an account to reviewer or revoke reviewer access.

    A administrator can never change their own role, and the admin role is
    never granted through this API. Every change is appended to the
    role-audit log with the acting administrator, previous role, new role,
    timestamp and optional reason.
    """

    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id == admin.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrators cannot change their own role",
        )
    if target.role == payload.role:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Account already has the {payload.role} role",
        )
    previous_role = target.role
    target.role = payload.role
    db.add(
        RoleAuditLog(
            admin_id=admin.id,
            target_user_id=target.id,
            previous_role=previous_role,
            new_role=payload.role,
            reason=payload.reason,
        )
    )
    db.commit()
    db.refresh(target)
    return ApiResponse(data=UserAdminRead.model_validate(target))


@router.get("/role-audit", response_model=ApiResponse[list[RoleAuditRead]])
def list_role_audit(
    _admin: Admin,
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApiResponse[list[RoleAuditRead]]:
    events = db.scalars(
        select(RoleAuditLog)
        .order_by(RoleAuditLog.created_at.desc(), RoleAuditLog.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return ApiResponse(
        data=[RoleAuditRead.model_validate(event) for event in events]
    )
