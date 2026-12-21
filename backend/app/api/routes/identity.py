"""IDENTITY module routes: device registration and session lifecycle."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst, require_any
from app.api.serializers import assessment_out, device_out, event_out, session_out
from app.core.database import get_db
from app.core.utils import utcnow
from app.models import SessionRecord, User
from app.modules.audit.service import record_audit
from app.modules.identity.service import list_devices, register_device
from app.schemas.schemas import DeviceCreate

router = APIRouter(prefix="/identity", tags=["identity"])


@router.get("/devices")
def get_devices(
    entity_id: str | None = None,
    user: User = Depends(require_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return {"items": [device_out(device) for device in list_devices(db, entity_id)]}


@router.post("/devices", status_code=201)
def create_device(
    payload: DeviceCreate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device, result = register_device(db, payload, user.email)
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="identity.device_registered",
        resource_type="device",
        resource_id=device.device_id,
        details={"entity_id": device.entity_id, "trusted": device.trusted, "risk_score": result.event.risk_score},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return {
        "device": device_out(device),
        "event": event_out(result.event),
        "assessment": assessment_out(result.assessment),
    }


@router.get("/sessions")
def all_sessions(
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.scalars(select(SessionRecord).order_by(SessionRecord.created_at.desc()).limit(200)).all()
    return {"items": [session_out(row) for row in rows]}


@router.post("/sessions/{session_id}/revoke")
def revoke_session(
    session_id: str,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    session = db.get(SessionRecord, session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found.")
    if session.revoked_at is None:
        session.revoked_at = utcnow()
    owner = db.get(User, session.user_id)
    if owner is not None:
        owner.token_version += 1
    record_audit(
        db,
        actor=admin.email,
        actor_role=admin.role,
        action="identity.session_revoked",
        resource_type="session",
        resource_id=session.id,
        details={"target_user": owner.email if owner else session.user_id},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return session_out(session)
