"""Authentication routes: login, logout, MFA (TOTP), sessions."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_token_claims
from app.api.serializers import organization_out, session_out, user_out
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    create_access_token,
    create_csrf_token,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    hash_password,
    password_needs_rehash,
    password_policy_errors,
    totp_provisioning_uri,
    verify_dummy_password,
    verify_password,
    verify_totp_counter,
)
from app.core.utils import iso_z, utcnow
from app.events.pipeline import ingest_event
from app.models import AuditLog, Organization, SessionRecord, User
from app.modules.audit.service import record_audit
from app.schemas.schemas import (
    LoginRequest,
    MfaDisableRequest,
    MfaEnableRequest,
    OrganizationApplyRequest,
    PasswordChangeRequest,
    RegisterRequest,
)

router = APIRouter(prefix="/auth", tags=["auth"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _set_session_cookies(response: Response, token: str, jti: str, exp: int) -> None:
    """Store the session token in an HttpOnly cookie and set the CSRF cookie.

    The session cookie cannot be read by page scripts. The separate CSRF cookie is
    readable by the console so it can echo the value in the X-CSRF-Token header.
    """
    secure = get_settings().environment == "production"
    max_age = max(0, exp - int(datetime.now(tz=timezone.utc).timestamp()))
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        max_age=max_age,
        path="/",
        httponly=True,
        secure=secure,
        samesite="strict",
    )
    response.set_cookie(
        CSRF_COOKIE_NAME,
        create_csrf_token(jti),
        max_age=max_age,
        path="/",
        httponly=False,
        secure=secure,
        samesite="strict",
    )


def _clear_session_cookies(response: Response) -> None:
    secure = get_settings().environment == "production"
    response.delete_cookie(
        SESSION_COOKIE_NAME, path="/", httponly=True, secure=secure, samesite="strict"
    )
    response.delete_cookie(
        CSRF_COOKIE_NAME, path="/", httponly=False, secure=secure, samesite="strict"
    )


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
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    email = payload.email.strip().lower()
    ip = _client_ip(request)
    generic_error = "Invalid email or password."
    settings = get_settings()
    if settings.honeytoken_emails and email in settings.honeytoken_emails:
        record_audit(
            db,
            actor=email[:128],
            action="security.honeytoken.tripped",
            resource_type="honeytoken",
            resource_id="login",
            details={"kind": "login", "ip": ip},
            ip_address=ip,
        )
        db.commit()
        raise HTTPException(status_code=401, detail=generic_error)
    user = db.scalars(select(User).where(User.email == email)).first()
    if user is None:
        # Do the same password work as a real account so timing does not reveal
        # whether the email exists.
        verify_dummy_password(payload.password)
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

    if not verify_password(payload.password, user.hashed_password):
        _failed_login(db, request, user, reason="bad_password")
        raise HTTPException(status_code=401, detail=generic_error)
    if password_needs_rehash(user.hashed_password):
        # Upgrade old hashes (for example PBKDF2) to memory-hard scrypt on login.
        user.hashed_password = hash_password(payload.password)

    # Check lock and account state only after the password is correct, so a
    # failed login does not reveal whether an account exists or is locked.
    now = utcnow()
    if user.locked_until is not None and user.locked_until > now:
        raise HTTPException(status_code=423, detail="Account is temporarily locked after repeated failures.")
    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="Account is not active. Wait for administrator approval or contact an administrator.",
        )

    if user.mfa_enabled:
        if not payload.totp_code:
            raise HTTPException(status_code=401, detail="MFA code required.")
        totp_secret = decrypt_totp_secret(user.totp_secret or "")
        matched_counter = verify_totp_counter(totp_secret, payload.totp_code)
        if matched_counter is None:
            _failed_login(db, request, user, reason="bad_mfa_code")
            raise HTTPException(status_code=401, detail="Invalid MFA code.")
        if user.totp_last_counter is not None and matched_counter <= user.totp_last_counter:
            _failed_login(db, request, user, reason="reused_mfa_code")
            raise HTTPException(
                status_code=401,
                detail="MFA code has already been used. Wait for the next code.",
            )
        user.totp_last_counter = matched_counter
        if user.totp_secret and not user.totp_secret.startswith("enc:v1:"):
            # Upgrade legacy plaintext MFA secrets to encrypted storage.
            user.totp_secret = encrypt_totp_secret(totp_secret)

    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    user_agent = (request.headers.get("user-agent") or "")[:255]
    ua_hash = hashlib.sha256(user_agent.encode("utf-8")).hexdigest()[:16]
    previous_logins = db.scalars(
        select(AuditLog)
        .where(AuditLog.action == "auth.login_success", AuditLog.actor == user.email)
        .order_by(AuditLog.id.desc())
        .limit(50)
    ).all()
    new_device = False
    if previous_logins:
        seen = {
            (str((entry.details or {}).get("ip", "")), str((entry.details or {}).get("ua_hash", "")))
            for entry in previous_logins
        }
        legacy_ip_match = any(prev_ip == ip and not prev_ua for prev_ip, prev_ua in seen)
        new_device = (ip, ua_hash) not in seen and not legacy_ip_match
    mfa_required = user.role in settings.mfa_required_roles
    scope = "mfa_setup" if (mfa_required and not user.mfa_enabled) else "full"
    token, jti, exp = create_access_token(user.id, user.role, user.token_version, scope=scope)
    session = SessionRecord(
        user_id=user.id,
        jti=jti,
        ip_address=ip,
        user_agent=user_agent,
        expires_at=datetime.fromtimestamp(exp, tz=timezone.utc).replace(tzinfo=None),
    )
    db.add(session)
    db.flush()
    _set_session_cookies(response, token, jti, exp)
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.login_success",
        resource_type="session",
        resource_id=session.id,
        details={"ip": ip, "scope": scope, "ua_hash": ua_hash, "new_device": new_device},
        ip_address=ip,
    )
    from app.schemas.schemas import EventIn

    if new_device:
        record_audit(
            db,
            actor=user.email,
            actor_role=user.role,
            action="auth.login_new_device",
            resource_type="session",
            resource_id=session.id,
            details={"ip": ip, "ua_hash": ua_hash},
            ip_address=ip,
        )
        ingest_event(
            db,
            EventIn(
                source_module="identity",
                category="login_success",
                severity="high",
                entity_id=f"user:{user.id}",
                title="Login from a new device or network",
                description="A successful login came from an IP address and browser that this account has not used in recent logins.",
                metadata={"email": user.email, "ip": ip, "ua_hash": ua_hash, "new_device": True},
                is_synthetic=False,
            ),
            actor="auth-service",
            allow_correlation=False,
        )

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
                "new_device": new_device if not device_id else (False if device_id else new_device),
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
        "new_device": new_device,
    }


def _unique_org_slug(db: Session, name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:100] or "org"
    candidate = base
    suffix = 2
    while db.scalars(select(Organization).where(Organization.slug == candidate)).first() is not None:
        candidate = f"{base}-{suffix}"
        suffix += 1
    return candidate


@router.post("/register", status_code=201)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    settings = get_settings()
    if not settings.registration_enabled:
        raise HTTPException(status_code=403, detail="Registration is closed.")
    ip = _client_ip(request)
    errors = password_policy_errors(payload.password)
    if errors:
        raise HTTPException(status_code=422, detail=" ".join(errors))
    existing = db.scalars(select(User).where(User.email == payload.email)).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Email is already registered.")
    user = User(
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role="viewer",
        is_active=False,
    )
    db.add(user)
    db.flush()
    record_audit(
        db,
        actor=user.email,
        action="auth.register",
        resource_type="user",
        resource_id=user.id,
        details={"status": "pending_approval", "ip": ip},
        ip_address=ip,
    )
    db.commit()
    return {
        "status": "pending_approval",
        "message": "Account created. A platform administrator must activate it before you can sign in.",
    }


@router.post("/register-organization", status_code=201)
def register_organization(
    payload: OrganizationApplyRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    if not settings.registration_enabled:
        raise HTTPException(status_code=403, detail="Registration is closed.")
    ip = _client_ip(request)
    errors = password_policy_errors(payload.admin_password)
    if errors:
        raise HTTPException(status_code=422, detail=" ".join(errors))
    existing = db.scalars(select(User).where(User.email == payload.admin_email)).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Email is already registered.")
    organization = Organization(
        name=payload.organization_name,
        slug=_unique_org_slug(db, payload.organization_name),
        contact_email=payload.contact_email,
        status="pending",
        notes=payload.notes,
    )
    db.add(organization)
    db.flush()
    admin_user = User(
        email=payload.admin_email,
        full_name=payload.admin_full_name,
        hashed_password=hash_password(payload.admin_password),
        role="org_admin",
        is_active=False,
        organization_id=organization.id,
    )
    db.add(admin_user)
    db.flush()
    record_audit(
        db,
        actor=admin_user.email,
        action="organization.applied",
        resource_type="organization",
        resource_id=organization.id,
        details={
            "organization_name": organization.name,
            "slug": organization.slug,
            "status": "pending",
            "ip": ip,
        },
        ip_address=ip,
    )
    db.commit()
    return {
        "status": "pending_approval",
        "organization": organization_out(organization),
        "message": "Application received. A platform administrator must approve the organization and activate the account.",
    }


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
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
    _clear_session_cookies(response)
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


@router.post("/password/change")
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Change the signed-in user's password and end every older session."""
    ip = _client_ip(request)
    if not verify_password(payload.current_password, user.hashed_password):
        record_audit(
            db,
            actor=user.email,
            actor_role=user.role,
            action="auth.password_change_failed",
            resource_type="user",
            resource_id=user.id,
            details={"reason": "bad_current_password", "ip": ip},
            ip_address=ip,
        )
        # Count this like a failed login so a stolen session cannot guess the
        # current password without limit.
        _failed_login(db, request, user, reason="bad_password_change")
        db.commit()
        raise HTTPException(status_code=401, detail="Current password is not correct.")
    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=422, detail="New password must be different from the current password."
        )
    errors = password_policy_errors(payload.new_password)
    if errors:
        raise HTTPException(status_code=422, detail=" ".join(errors))
    user.hashed_password = hash_password(payload.new_password)
    user.token_version += 1
    now = utcnow()
    active_sessions = list(
        db.scalars(
            select(SessionRecord).where(
                SessionRecord.user_id == user.id, SessionRecord.revoked_at.is_(None)
            )
        ).all()
    )
    for session_row in active_sessions:
        session_row.revoked_at = now
    token, jti, exp = create_access_token(user.id, user.role, user.token_version)
    fresh = SessionRecord(
        user_id=user.id,
        jti=jti,
        ip_address=ip,
        user_agent=(request.headers.get("user-agent") or "")[:255],
        expires_at=datetime.fromtimestamp(exp, tz=timezone.utc).replace(tzinfo=None),
    )
    db.add(fresh)
    db.flush()
    _set_session_cookies(response, token, jti, exp)
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.password_changed",
        resource_type="user",
        resource_id=user.id,
        details={"ip": ip, "sessions_revoked": len(active_sessions)},
        ip_address=ip,
    )
    db.flush()
    from app.schemas.schemas import EventIn

    ingest_event(
        db,
        EventIn(
            source_module="identity",
            category="login_success",
            severity="high",
            entity_id=f"user:{user.id}",
            title="Password changed",
            description="The account password was changed and all older sessions were ended.",
            metadata={"email": user.email, "ip": ip, "password_changed": True},
            is_synthetic=False,
        ),
        actor="auth-service",
        allow_correlation=False,
    )
    db.commit()
    return {
        "status": "password_changed",
        "access_token": token,
        "token_type": "bearer",
        "expires_at": iso_z(datetime.fromtimestamp(exp, tz=timezone.utc).replace(tzinfo=None)),
        "sessions_revoked": len(active_sessions),
        "user": user_out(user),
    }


@router.post("/mfa/setup")
def mfa_setup(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict[str, str]:
    if user.mfa_enabled:
        raise HTTPException(status_code=409, detail="MFA is already enabled. Disable it first to enroll again.")
    secret = generate_totp_secret()
    # Only the encrypted secret is stored. The plaintext value is shown once.
    user.totp_secret = encrypt_totp_secret(secret)
    user.totp_last_counter = None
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
    response: Response,
    claims: dict = Depends(get_token_claims),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not user.totp_secret:
        raise HTTPException(status_code=400, detail="Start MFA setup first.")
    totp_secret = decrypt_totp_secret(user.totp_secret)
    if verify_totp_counter(totp_secret, payload.code) is None:
        raise HTTPException(status_code=400, detail="Invalid MFA code.")
    if not user.totp_secret.startswith("enc:v1:"):
        user.totp_secret = encrypt_totp_secret(totp_secret)
    user.mfa_enabled = True
    user.totp_last_counter = None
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
        _set_session_cookies(response, token, jti, exp)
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
        record_audit(
            db,
            actor=user.email,
            actor_role=user.role,
            action="auth.mfa_disable_failed",
            resource_type="user",
            resource_id=user.id,
            details={"reason": "bad_password", "ip": _client_ip(request)},
            ip_address=_client_ip(request),
        )
        _failed_login(db, request, user, reason="bad_password_mfa_disable")
        db.commit()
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
    user.totp_last_counter = None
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
