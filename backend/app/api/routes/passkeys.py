"""WebAuthn / Passkey registration, assertion login, listing and revocation routes.

TOTP MFA remains enabled as a fallback until passkeys have been tested across
hardware keys and platform authenticators.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, verify_step_up
from app.api.routes.auth import _client_ip, _set_session_cookies
from app.api.serializers import user_out
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import create_access_token
from app.core.utils import iso_z, utcnow
from app.core.webauthn import (
    SUPPORTED_ALGS,
    PasskeyCloneError,
    WebAuthnError,
    b64url_encode,
    verify_authentication_response,
    verify_registration_response,
)
from app.events.pipeline import ingest_event
from app.models import PasskeyCredential, SessionRecord, User, WebAuthnChallenge
from app.modules.audit.service import record_audit
from app.schemas.schemas import (
    EventIn,
    PasskeyLoginOptionsRequest,
    PasskeyLoginVerifyRequest,
    PasskeyRegisterOptionsRequest,
    PasskeyRegisterVerifyRequest,
    PasskeyRevokeRequest,
)

router = APIRouter(prefix="/auth/passkeys", tags=["passkeys"])


def _passkey_out(row: PasskeyCredential) -> dict[str, Any]:
    return {
        "id": row.id,
        "label": row.label,
        "algorithm": row.algorithm,
        "transports": row.transports or [],
        "backup_eligible": bool(row.backup_eligible),
        "backup_state": bool(row.backup_state),
        "sign_count": row.sign_count,
        "created_at": iso_z(row.created_at),
        "last_used_at": iso_z(row.last_used_at),
        "revoked_at": iso_z(row.revoked_at),
        "active": row.revoked_at is None,
    }


def _issue_challenge(db: Session, *, purpose: str, user_id: str | None) -> WebAuthnChallenge:
    settings = get_settings()
    now = utcnow()
    challenge_b64 = b64url_encode(secrets.token_bytes(32))
    row = WebAuthnChallenge(
        user_id=user_id,
        purpose=purpose,
        challenge=challenge_b64,
        expires_at=now + timedelta(seconds=settings.webauthn_challenge_ttl_seconds),
    )
    db.add(row)
    db.flush()
    return row


def _consume_challenge(
    db: Session, *, challenge_id: str, purpose: str, user_id: str | None = None
) -> WebAuthnChallenge:
    row = db.get(WebAuthnChallenge, challenge_id)
    now = utcnow()
    if row is None or row.purpose != purpose or row.used_at is not None or row.expires_at < now:
        raise HTTPException(status_code=400, detail="WebAuthn challenge is invalid or expired.")
    if user_id is not None and row.user_id != user_id:
        raise HTTPException(status_code=400, detail="WebAuthn challenge does not belong to this account.")
    row.used_at = now
    db.flush()
    return row


@router.get("")
def list_passkeys(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.scalars(
        select(PasskeyCredential)
        .where(PasskeyCredential.user_id == user.id)
        .order_by(PasskeyCredential.created_at.desc())
    ).all()
    return {"items": [_passkey_out(row) for row in rows]}


@router.post("/register/options")
def register_options(
    payload: PasskeyRegisterOptionsRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    challenge = _issue_challenge(db, purpose="register", user_id=user.id)
    existing = db.scalars(
        select(PasskeyCredential).where(
            PasskeyCredential.user_id == user.id,
            PasskeyCredential.revoked_at.is_(None),
        )
    ).all()
    db.commit()
    return {
        "challenge_id": challenge.id,
        "publicKey": {
            "challenge": challenge.challenge,
            "rp": {"id": settings.webauthn_rp_id, "name": settings.webauthn_rp_name},
            "user": {
                "id": b64url_encode(user.id.encode("utf-8")),
                "name": user.email,
                "displayName": user.full_name or user.email,
            },
            "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in SUPPORTED_ALGS],
            "timeout": settings.webauthn_challenge_ttl_seconds * 1000,
            "attestation": "none",
            "authenticatorSelection": {
                "residentKey": "preferred",
                "userVerification": (
                    "required" if user.role in settings.mfa_required_roles else "preferred"
                ),
            },
            "excludeCredentials": [
                {
                    "type": "public-key",
                    "id": item.credential_id,
                    "transports": item.transports or [],
                }
                for item in existing
            ],
        },
        "label": payload.label.strip()[:128],
    }


@router.post("/register/verify", status_code=201)
def register_verify(
    payload: PasskeyRegisterVerifyRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    verify_step_up(
        db,
        user,
        request,
        current_password=payload.current_password,
        totp_code=payload.totp_code,
        action="auth.passkey_register",
    )
    challenge = _consume_challenge(
        db, challenge_id=payload.challenge_id, purpose="register", user_id=user.id
    )
    try:
        verified = verify_registration_response(
            client_data_json_b64=payload.client_data_json,
            attestation_object_b64=payload.attestation_object,
            expected_challenge=challenge.challenge,
            rp_id=settings.webauthn_rp_id,
            allowed_origins=settings.webauthn_origins,
            require_user_verification=user.role in settings.mfa_required_roles,
        )
    except WebAuthnError as exc:
        db.commit()
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    existing = db.scalars(
        select(PasskeyCredential).where(PasskeyCredential.credential_id == verified.credential_id)
    ).first()
    if existing is not None:
        db.commit()
        raise HTTPException(status_code=409, detail="This passkey is already registered.")

    record = PasskeyCredential(
        user_id=user.id,
        credential_id=verified.credential_id,
        public_key_cose=verified.public_key_cose,
        algorithm=verified.algorithm,
        sign_count=verified.sign_count,
        label=(payload.label or "Security key").strip()[:128],
        transports=[item[:32] for item in payload.transports[:8]],
        aaguid=verified.aaguid,
        backup_eligible=verified.backup_eligible,
        backup_state=verified.backup_state,
    )
    db.add(record)
    db.flush()
    ip = _client_ip(request)
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.passkey_registered",
        resource_type="passkey",
        resource_id=record.id,
        details={
            "label": record.label,
            "algorithm": record.algorithm,
            "aaguid": record.aaguid,
            "totp_kept_as_fallback": user.mfa_enabled,
        },
        ip_address=ip,
    )
    db.commit()
    return _passkey_out(record)


@router.post("/login/options")
def login_options(
    payload: PasskeyLoginOptionsRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Issue a WebAuthn assertion challenge without revealing whether an email exists."""
    settings = get_settings()
    email = payload.email.strip().lower()
    user = db.scalars(select(User).where(User.email == email, User.is_active.is_(True))).first()
    allow_credentials: list[dict[str, Any]] = []
    if user is not None:
        creds = db.scalars(
            select(PasskeyCredential).where(
                PasskeyCredential.user_id == user.id,
                PasskeyCredential.revoked_at.is_(None),
            )
        ).all()
        allow_credentials = [
            {
                "type": "public-key",
                "id": item.credential_id,
                "transports": item.transports or [],
            }
            for item in creds
        ]
    challenge = _issue_challenge(db, purpose="authenticate", user_id=user.id if user else None)
    db.commit()
    require_uv = bool(
        user is not None and user.role in settings.mfa_required_roles and user.mfa_enabled
    )
    return {
        "challenge_id": challenge.id,
        "publicKey": {
            "challenge": challenge.challenge,
            "rpId": settings.webauthn_rp_id,
            "timeout": settings.webauthn_challenge_ttl_seconds * 1000,
            "userVerification": "required" if require_uv else "preferred",
            "allowCredentials": allow_credentials,
        },
    }


@router.post("/login/verify")
def login_verify(
    payload: PasskeyLoginVerifyRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    ip = _client_ip(request)
    challenge = _consume_challenge(db, challenge_id=payload.challenge_id, purpose="authenticate")
    credential = db.scalars(
        select(PasskeyCredential).where(
            PasskeyCredential.credential_id == payload.credential_id,
            PasskeyCredential.revoked_at.is_(None),
        )
    ).first()
    if credential is None:
        db.commit()
        raise HTTPException(status_code=401, detail="Passkey authentication failed.")
    if challenge.user_id is not None and challenge.user_id != credential.user_id:
        db.commit()
        raise HTTPException(status_code=401, detail="Passkey authentication failed.")

    user = db.get(User, credential.user_id)
    now = utcnow()
    if user is None or not user.is_active:
        db.commit()
        raise HTTPException(status_code=401, detail="Passkey authentication failed.")
    if user.locked_until is not None and user.locked_until > now:
        db.commit()
        raise HTTPException(status_code=423, detail="Account is temporarily locked.")

    try:
        assertion = verify_authentication_response(
            client_data_json_b64=payload.client_data_json,
            authenticator_data_b64=payload.authenticator_data,
            signature_b64=payload.signature,
            stored_public_key_cose_b64=credential.public_key_cose,
            stored_sign_count=credential.sign_count,
            expected_challenge=challenge.challenge,
            rp_id=settings.webauthn_rp_id,
            allowed_origins=settings.webauthn_origins,
            require_user_verification=(
                user.role in settings.mfa_required_roles and user.mfa_enabled
            ),
        )
    except PasskeyCloneError as exc:
        record_audit(
            db,
            actor=user.email,
            actor_role=user.role,
            action="auth.passkey_clone_detected",
            resource_type="passkey",
            resource_id=credential.id,
            details={"stored_sign_count": credential.sign_count, "ip": ip},
            ip_address=ip,
        )
        ingest_event(
            db,
            EventIn(
                source_module="identity",
                category="login_failure",
                severity="critical",
                entity_id=f"user:{user.id}",
                title="Possible cloned passkey detected",
                description="Passkey signature counter failed to advance during authentication.",
                metadata={"email": user.email, "passkey_id": credential.id, "ip": ip},
                is_synthetic=False,
            ),
            actor="auth-service",
            allow_correlation=False,
        )
        db.commit()
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except WebAuthnError as exc:
        record_audit(
            db,
            actor=user.email,
            actor_role=user.role,
            action="auth.passkey_login_failed",
            resource_type="passkey",
            resource_id=credential.id,
            details={"reason": str(exc), "ip": ip},
            ip_address=ip,
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Passkey authentication failed.") from exc

    credential.sign_count = assertion.sign_count
    credential.backup_eligible = assertion.backup_eligible
    credential.backup_state = assertion.backup_state
    credential.last_used_at = now
    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    # Keep TOTP MFA policy active until passkeys are validated in production.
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
    _set_session_cookies(response, token, jti, exp)
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.passkey_login_success",
        resource_type="passkey",
        resource_id=credential.id,
        details={"ip": ip, "amr": ["hwk"], "user_verified": assertion.user_verified},
        ip_address=ip,
    )
    db.commit()
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": iso_z(datetime.fromtimestamp(exp, tz=timezone.utc).replace(tzinfo=None)),
        "user": user_out(user),
        "mfa_enabled": user.mfa_enabled,
        "mfa_required": mfa_required,
        "mfa_enrollment_required": scope != "full",
    }


@router.delete("/{passkey_id}")
def revoke_passkey(
    passkey_id: str,
    payload: PasskeyRevokeRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    record = db.get(PasskeyCredential, passkey_id)
    if record is None or record.user_id != user.id:
        raise HTTPException(status_code=404, detail="Passkey not found.")

    verify_step_up(
        db,
        user,
        request,
        current_password=payload.current_password,
        totp_code=payload.totp_code,
        action="auth.passkey_revoke",
    )

    if record.revoked_at is None:
        record.revoked_at = utcnow()
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.passkey_revoked",
        resource_type="passkey",
        resource_id=record.id,
        ip_address=_client_ip(request),
    )
    db.commit()
    return {"status": "revoked"}
