"""Authentication routes: login, logout, MFA (TOTP), sessions."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_token_claims
from app.api.serializers import session_out, user_out
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (
    create_access_token,
    generate_totp_secret,
    totp_provisioning_uri,
    verify_password,
    verify_totp,
)
from app.core.utils import iso_z, utcnow
from app.events.pipeline import ingest_event
from app.models import SessionRecord, User
from app.modules.audit.service import record_audit
from app.schemas.schemas import (
    LoginRequest,
    MfaDisableRequest,
    MfaEnableRequest,
)

router = APIRouter(prefix="/auth", tags=["auth"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _failed_login(
    db: Session,
    request: Request,
    user: User,
    *,
    reason: str,
    severity: str = "medium",
) -> None:
    settings = get_settings()
    ip = _client_ip(request)
    user.failed_attempts += 1
    if user.failed_attempts >= settings.login_max_failures:
        from datetime import timedelta

        user.locked_until = utcnow() + timedelta(minutes=settings.login_lockout_minutes)
    db.flush()
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.login_failed",
        resource_type="user",
        resource_id=user.id,
        details={"reason": reason, "ip": ip},
        ip_address=ip,
    )
    ingest_event(
        db,
        EventInFactory.login_failure(user, reason=reason, ip=ip, severity=severity),
        actor="auth-service",
    )


class EventInFactory:
    @staticmethod
    def login_failure(user: User, *, reason: str, ip: str, severity: str = "medium"):
        from app.schemas.schemas import EventIn

        return EventIn(
            source_module="identity",
            category="login_failure",
            severity=severity,
            entity_id=f"user:{user.id}",
            title="Failed login attempt",
            description=f"Login failed for {user.email} ({reason}).",
            metadata={"email": user.email, "reason": reason, "ip": ip},
            is_synthetic=False,
        )


@router.post("/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    email = payload.email.strip().lower()
    ip = _client_ip(request)
    generic_error = "Invalid email or password."
    user = db.scalars(select(User).where(User.email == email)).first()
    if user is None:
        record_audit(
            db,
            actor=email[:128],
            action="auth.login_failed",
            details={"reason": "unknown_account", "ip": ip},
            ip_address=ip,
        )
        from app.schemas.schemas import EventIn

        ingest_event(
            db,
            EventIn(
                source_module="identity",
                category="login_failure",
                severity="medium",
                entity_id="account:unknown",
                title="Failed login for unknown account",
                metadata={"email": email, "reason": "unknown_account", "ip": ip},
                is_synthetic=False,
            ),
            actor="auth-service",
        )
        raise HTTPException(status_code=401, detail=generic_error)

    now = utcnow()
    if user.locked_until is not None and user.locked_until > now:
        raise HTTPException(status_code=423, detail="Account is temporarily locked after repeated failures.")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is disabled. Contact an administrator.")

    if not verify_password(payload.password, user.hashed_password):
        _failed_login(db, request, user, reason="bad_password")
        raise HTTPException(status_code=401, detail=generic_error)

    if user.mfa_enabled:
        if not payload.totp_code:
            raise HTTPException(status_code=401, detail="MFA code required.")
        if not verify_totp(user.totp_secret or "", payload.totp_code):
            _failed_login(db, request, user, reason="bad_mfa_code")
            raise HTTPException(status_code=401, detail="Invalid MFA code.")

    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    settings = get_settings()
    mfa_required = user.role in settings.mfa_required_roles
    scope = "mfa_setup" if (mfa_required and not user.mfa_enabled) else "full"
    token, jti, exp = create_access_token(user.id, user.role, user.token_version, scope=scope)
    session = SessionRecord(
        user_id=user.id,
        jti=jti,
        ip_address=ip,
        user_agent=(request.headers.get("user-agent") or "")[:255],
        expires_at=datetime.fromtimestamp(exp, tz=timezone.utc).replace(tzinfo=None),
    )
    db.add(session)
    db.flush()
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.login_success",
        resource_type="session",
        resource_id=session.id,
        details={"ip": ip, "scope": scope},
        ip_address=ip,
    )
    from app.schemas.schemas import EventIn

    device_id = request.headers.get("x-device-id")
    ingest_event(
        db,
        EventIn(
            source_module="identity",
            category="login_success",
            severity="low",
            entity_id=f"user:{user.id}",
            title=f"Successful login for {user.email}",
            metadata={
                "email": user.email,
                "ip": ip,
                "device_id": device_id,
                "new_device": False if device_id else None,
            },
            is_synthetic=False,
        ),
        actor="auth-service",
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": iso_z(datetime.fromtimestamp(exp, tz=timezone.utc).replace(tzinfo=None)),
        "user": user_out(user),
        "mfa_enabled": user.mfa_enabled,
        "mfa_required": mfa_required,
        "mfa_enrollment_required": scope != "full",
    }


@router.post("/logout")
def logout(
    request: Request,
    claims: dict = Depends(get_token_claims),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    session = db.scalars(select(SessionRecord).where(SessionRecord.jti == str(claims.get("jti", "")))).first()
    if session is not None and session.revoked_at is None:
        session.revoked_at = utcnow()
    user = db.get(User, str(claims.get("sub", "")))
    record_audit(
        db,
        actor=user.email if user else str(claims.get("sub", "")),
        actor_role=user.role if user else "",
        action="auth.logout",
        resource_type="session",
        resource_id=session.id if session else "",
        ip_address=_client_ip(request),
    )
    db.commit()
    return {"status": "logged_out"}


@router.get("/me")
def me(
    claims: dict = Depends(get_token_claims),
    user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return {**user_out(user), "mfa_enrollment_required": claims.get("scope", "full") != "full"}


@router.get("/sessions")
def my_sessions(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.scalars(
        select(SessionRecord).where(SessionRecord.user_id == user.id).order_by(SessionRecord.created_at.desc()).limit(50)
    ).all()
    return {"items": [session_out(row) for row in rows]}


@router.delete("/sessions/{session_id}")
def revoke_my_session(
    session_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    session = db.get(SessionRecord, session_id)
    if session is None or session.user_id != user.id:
        raise HTTPException(status_code=404, detail="Session not found.")
    if session.revoked_at is None:
        session.revoked_at = utcnow()
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.session_revoked",
        resource_type="session",
        resource_id=session.id,
        ip_address=_client_ip(request),
    )
    db.commit()
    return {"status": "revoked"}


@router.post("/mfa/setup")
def mfa_setup(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, str]:
    if user.mfa_enabled:
        raise HTTPException(status_code=409, detail="MFA is already enabled. Disable it first to enroll again.")
    secret = generate_totp_secret()
    user.totp_secret = secret
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.mfa_setup_started",
        resource_type="user",
        resource_id=user.id,
        ip_address=_client_ip(request),
    )
    db.commit()
    return {"secret": secret, "provisioning_uri": totp_provisioning_uri(secret, user.email)}


@router.post("/mfa/enable")
def mfa_enable(
    payload: MfaEnableRequest,
    request: Request,
    claims: dict = Depends(get_token_claims),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not user.totp_secret:
        raise HTTPException(status_code=400, detail="Start MFA setup first.")
    if not verify_totp(user.totp_secret, payload.code):
        raise HTTPException(status_code=400, detail="Invalid MFA code.")
    user.mfa_enabled = True
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.mfa_enabled",
        resource_type="user",
        resource_id=user.id,
        ip_address=_client_ip(request),
    )
    db.flush()
    from app.schemas.schemas import EventIn

    ingest_event(
        db,
        EventIn(
            source_module="identity",
            category="mfa_event",
            severity="low",
            entity_id=f"user:{user.id}",
            title="MFA enabled",
            metadata={"action": "enable", "email": user.email, "is_self_service": True},
            is_synthetic=False,
        ),
        actor="auth-service",
    )
    result: dict[str, Any] = {"mfa_enabled": True, "user": user_out(user)}
    if claims.get("scope", "full") != "full":
        current = db.scalars(
            select(SessionRecord).where(SessionRecord.jti == str(claims.get("jti", "")))
        ).first()
        if current is not None and current.revoked_at is None:
            current.revoked_at = utcnow()
        token, jti, exp = create_access_token(user.id, user.role, user.token_version)
        ip = _client_ip(request)
        upgrade = SessionRecord(
            user_id=user.id,
            jti=jti,
            ip_address=ip,
            user_agent=(request.headers.get("user-agent") or "")[:255],
            expires_at=datetime.fromtimestamp(exp, tz=timezone.utc).replace(tzinfo=None),
        )
        db.add(upgrade)
        db.flush()
        record_audit(
            db,
            actor=user.email,
            actor_role=user.role,
            action="auth.mfa_session_upgraded",
            resource_type="session",
            resource_id=upgrade.id,
            details={"ip": ip},
            ip_address=ip,
        )
        db.commit()
        result.update(
            {
                "access_token": token,
                "token_type": "bearer",
                "expires_at": iso_z(
                    datetime.fromtimestamp(exp, tz=timezone.utc).replace(tzinfo=None)
                ),
            }
        )
    return result


@router.post("/mfa/disable")
def mfa_disable(
    payload: MfaDisableRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Password is not correct.")
    settings = get_settings()
    if user.role in settings.mfa_required_roles:
        raise HTTPException(
            status_code=403,
            detail="MFA is required for your role and cannot be disabled.",
        )
    if not user.mfa_enabled:
        raise HTTPException(status_code=409, detail="MFA is not enabled.")
    user.mfa_enabled = False
    user.totp_secret = None
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.mfa_disabled",
        resource_type="user",
        resource_id=user.id,
        ip_address=_client_ip(request),
    )
    db.flush()
    from app.schemas.schemas import EventIn

    ingest_event(
        db,
        EventIn(
            source_module="identity",
            category="mfa_event",
            severity="high",
            entity_id=f"user:{user.id}",
            title="MFA disabled",
            metadata={"action": "disable", "email": user.email},
            is_synthetic=False,
        ),
        actor="auth-service",
    )
    return {"mfa_enabled": False, "user": user_out(user)}
