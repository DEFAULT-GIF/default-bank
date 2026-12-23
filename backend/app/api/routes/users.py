"""User administration (admin only)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, verify_step_up
from app.api.serializers import user_out
from app.core.database import get_db
from app.core.security import hash_password, password_policy_errors
from app.events.pipeline import ingest_event
from app.models import User
from app.modules.audit.service import record_audit
from app.schemas.schemas import EventIn, UserCreate, UserUpdate

router = APIRouter(prefix="/users", tags=["admin"])


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get("")
def list_users(admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.scalars(select(User).order_by(User.created_at.asc())).all()
    return {"items": [user_out(row) for row in rows]}


@router.post("", status_code=201)
def create_user(
    payload: UserCreate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    errors = password_policy_errors(payload.password)
    if errors:
        raise HTTPException(status_code=422, detail=" ".join(errors))
    existing = db.scalars(select(User).where(User.email == payload.email)).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="A user with this email already exists.")
    user = User(
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.flush()
    record_audit(
        db,
        actor=admin.email,
        actor_role=admin.role,
        action="user.created",
        resource_type="user",
        resource_id=user.id,
        details={"email": user.email, "role": user.role},
        ip_address=_ip(request),
    )
    db.commit()
    return user_out(user)


@router.patch("/{user_id}")
def update_user(
    user_id: str,
    payload: UserUpdate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    changes: dict[str, Any] = {}
    if payload.role is not None and payload.role != target.role:
        if target.id == admin.id:
            raise HTTPException(status_code=400, detail="You cannot change your own role.")
        changes["role"] = {"from": target.role, "to": payload.role}
    if payload.is_active is not None and payload.is_active != target.is_active:
        if target.id == admin.id and payload.is_active is False:
            raise HTTPException(status_code=400, detail="You cannot disable your own account.")
        changes["is_active"] = {"from": target.is_active, "to": payload.is_active}
    if payload.full_name is not None and payload.full_name != target.full_name:
        changes["full_name"] = payload.full_name

    if "role" in changes and target.role == "admin" and changes["role"]["to"] != "admin":
        admins = int(db.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True))) or 0)
        if admins <= 1:
            raise HTTPException(status_code=400, detail="At least one active administrator is required.")
    if "is_active" in changes and changes["is_active"]["to"] is False and target.role == "admin":
        admins = int(
            db.scalar(
                select(func.count()).select_from(User).where(
                    User.role == "admin", User.is_active.is_(True), User.id != target.id
                )
            )
            or 0
        )
        if admins < 1:
            raise HTTPException(status_code=400, detail="At least one active administrator is required.")

    step_up_method: str | None = None
    if "role" in changes or ("is_active" in changes and target.role == "admin"):
        step_up_method = verify_step_up(
            db,
            admin,
            request,
            current_password=payload.current_password,
            totp_code=payload.totp_code,
            action="user.role_or_admin_update",
        )

    if payload.role is not None:
        target.role = payload.role
    if payload.is_active is not None:
        target.is_active = payload.is_active
    if payload.full_name is not None:
        target.full_name = payload.full_name
    if "role" in changes or "is_active" in changes:
        target.token_version += 1
    record_audit(
        db,
        actor=admin.email,
        actor_role=admin.role,
        action="user.updated",
        resource_type="user",
        resource_id=target.id,
        details={"changes": changes, **({"step_up_method": step_up_method} if step_up_method else {})},
        ip_address=_ip(request),
    )
    if "role" in changes:
        db.flush()
        ingest_event(
            db,
            EventIn(
                source_module="identity",
                category="privilege_change",
                severity="medium",
                entity_id=f"user:{target.id}",
                title=f"Role changed from {changes['role']['from']} to {changes['role']['to']}",
                metadata={
                    "previous_role": changes["role"]["from"],
                    "new_role": target.role,
                    "changed_by": admin.email,
                    "target_email": target.email,
                },
                is_synthetic=False,
            ),
            actor=admin.email,
            allow_correlation=False,
        )
    db.commit()
    return user_out(target)
