"""Platform security controls: access review, emergency kill switch and canary routes."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, verify_step_up
from app.core.database import get_db
from app.core.utils import iso_z, utcnow
from app.models import Organization, SessionRecord, User
from app.modules.audit.service import record_audit
from app.schemas.schemas import EmergencyRevokeRequest

router = APIRouter(prefix="/admin/security", tags=["security_admin"])
canary_router = APIRouter(tags=["canary"])

PRIVILEGED_ROLES = frozenset({"admin", "org_admin", "analyst", "org_analyst"})


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get("/access-review")
def access_review(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return a point-in-time review of accounts, roles, MFA and live sessions."""
    now = utcnow()
    users = list(db.scalars(select(User).order_by(User.created_at.asc())).all())
    session_counts = {
        user_id: int(count)
        for user_id, count in db.execute(
            select(SessionRecord.user_id, func.count())
            .where(SessionRecord.revoked_at.is_(None), SessionRecord.expires_at > now)
            .group_by(SessionRecord.user_id)
        ).all()
    }
    items: list[dict[str, Any]] = []
    for user in users:
        privileged = user.role in PRIVILEGED_ROLES
        active_sessions = session_counts.get(user.id, 0)
        flags: list[str] = []
        if privileged and not user.mfa_enabled:
            flags.append("privileged_without_mfa")
        if privileged and not user.is_active:
            flags.append("disabled_privileged")
        if not user.is_active and active_sessions > 0:
            flags.append("session_on_disabled_account")
        if privileged and user.last_login_at is None:
            flags.append("privileged_never_signed_in")
        items.append(
            {
                "id": user.id,
                "email": user.email,
                "role": user.role,
                "organization_id": user.organization_id,
                "is_active": user.is_active,
                "mfa_enabled": user.mfa_enabled,
                "privileged": privileged,
                "last_login_at": iso_z(user.last_login_at),
                "active_sessions": active_sessions,
                "flags": flags,
            }
        )
    privileged_items = [item for item in items if item["privileged"]]
    return {
        "generated_at": iso_z(now),
        "items": items,
        "summary": {
            "total_users": len(items),
            "active_users": sum(1 for item in items if item["is_active"]),
            "privileged_users": len(privileged_items),
            "privileged_without_mfa": sum(
                1 for item in privileged_items if "privileged_without_mfa" in item["flags"]
            ),
            "mfa_enabled_users": sum(1 for item in items if item["mfa_enabled"]),
            "flagged_users": sum(1 for item in items if item["flags"]),
        },
    }


@router.post("/emergency/revoke-sessions")
def emergency_revoke_sessions(
    payload: EmergencyRevokeRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Kill switch: revoke all sessions for one organization or the whole platform."""
    scope = "all"
    if payload.organization_id:
        organization = db.get(Organization, payload.organization_id)
        if organization is None:
            raise HTTPException(status_code=404, detail="Organization not found.")
        scope = "organization"
        users = list(
            db.scalars(select(User).where(User.organization_id == organization.id)).all()
        )
    else:
        users = list(db.scalars(select(User)).all())
    step_up_method = verify_step_up(
        db,
        admin,
        request,
        current_password=payload.current_password,
        totp_code=payload.totp_code,
        action="security.emergency.revoke_all",
    )
    user_ids = [user.id for user in users]
    for user in users:
        user.token_version += 1
    sessions: list[SessionRecord] = []
    if user_ids:
        sessions = list(
            db.scalars(
                select(SessionRecord).where(
                    SessionRecord.user_id.in_(user_ids),
                    SessionRecord.revoked_at.is_(None),
                )
            ).all()
        )
        for session in sessions:
            session.revoked_at = utcnow()
    ip = _ip(request)
    record_audit(
        db,
        actor=admin.email,
        actor_role=admin.role,
        action="security.emergency.revoke_all",
        resource_type="security_control",
        resource_id=payload.organization_id or "all",
        details={
            "reason": payload.reason,
            "scope": scope,
            "organization_id": payload.organization_id,
            "users_affected": len(users),
            "sessions_revoked": len(sessions),
            "step_up_method": step_up_method,
        },
        ip_address=ip,
    )
    db.commit()
    return {
        "status": "revoked",
        "scope": scope,
        "organization_id": payload.organization_id,
        "users_affected": len(users),
        "sessions_revoked": len(sessions),
        "reason": payload.reason,
    }


def _trip_canary(db: Session, request: Request, path: str) -> JSONResponse:
    ip = _ip(request)
    record_audit(
        db,
        actor="canary-probe",
        actor_role="",
        action="security.honeytoken.tripped",
        resource_type="honeytoken",
        resource_id=path,
        details={"kind": "canary_route", "path": path, "ip": ip},
        ip_address=ip,
    )
    db.commit()
    return JSONResponse(status_code=404, content={"detail": "Not Found"})


@canary_router.api_route("/_canary/admin/export-keys", methods=["GET", "POST"])
def canary_export_keys(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    """Decoy route. No data exists here; any request is treated as hostile probing."""
    return _trip_canary(db, request, "/api/v1/_canary/admin/export-keys")


@canary_router.api_route("/_canary/db-dump", methods=["GET", "POST"])
def canary_db_dump(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    """Decoy route. No data exists here; any request is treated as hostile probing."""
    return _trip_canary(db, request, "/api/v1/_canary/db-dump")
