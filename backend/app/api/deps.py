"""Authentication and role-based access control dependencies."""
from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    decode_access_token,
    decrypt_totp_secret,
    verify_csrf_token,
    verify_password,
    verify_totp_counter,
)
from app.core.utils import utcnow
from app.models import Organization, SessionRecord, User
from app.modules.audit.service import record_audit

bearer_scheme = HTTPBearer(auto_error=False)


def unauthorized(detail: str = "Authentication required.") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def get_token_claims(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict:
    """Read the session from a Bearer header (API clients) or an HttpOnly cookie (browser).

    API clients that send ``Authorization: Bearer`` are not affected by CSRF because
    browsers do not attach that header automatically. Browser requests use the
    HttpOnly cookie and must echo the per-session CSRF token on unsafe methods.
    """
    from_cookie = False
    token = ""
    if request.headers.get("authorization"):
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise unauthorized()
        token = credentials.credentials
    else:
        token = request.cookies.get(SESSION_COOKIE_NAME, "")
        from_cookie = bool(token)
    if not token:
        raise unauthorized()
    claims = decode_access_token(token)
    if claims is None:
        raise unauthorized("Token is invalid or expired.")
    if from_cookie and request.method.upper() not in SAFE_METHODS:
        header_token = request.headers.get(CSRF_HEADER_NAME, "")
        if not verify_csrf_token(str(claims.get("jti", "")), header_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF check failed. Reload the page and try again.",
            )
    return claims


def get_current_user(
    claims: dict = Depends(get_token_claims),
    db: Session = Depends(get_db),
) -> User:
    user = db.get(User, str(claims.get("sub", "")))
    if user is None or not user.is_active:
        raise unauthorized("Account is not active.")
    if user.token_version != claims.get("ver"):
        raise unauthorized("Session is no longer valid.")
    session = db.scalars(
        select(SessionRecord).where(SessionRecord.jti == str(claims.get("jti", "")))
    ).first()
    if session is None or session.revoked_at is not None or session.expires_at < utcnow():
        raise unauthorized("Session has ended. Log in again.")
    return user


def require_roles(*roles: str) -> Callable[..., User]:
    def dependency(
        user: User = Depends(get_current_user),
        claims: dict = Depends(get_token_claims),
    ) -> User:
        if claims.get("scope", "full") != "full":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="MFA enrolment is required before you can use this feature.",
            )
        if user.organization_id is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Organization accounts can only use the organization portal.",
            )
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your role is not allowed to perform this action.",
            )
        return user

    return dependency


require_admin = require_roles("admin")
require_analyst = require_roles("admin", "analyst")
require_auditor = require_roles("admin", "auditor")
require_any = require_roles("admin", "analyst", "auditor", "viewer")


def require_org_roles(*roles: str) -> Callable[..., User]:
    def dependency(
        user: User = Depends(get_current_user),
        claims: dict = Depends(get_token_claims),
        db: Session = Depends(get_db),
    ) -> User:
        if claims.get("scope", "full") != "full":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="MFA enrolment is required before you can use this feature.",
            )
        if user.organization_id is None or user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Organization portal access is not allowed for this account.",
            )
        organization = db.get(Organization, user.organization_id)
        if organization is None or organization.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Organization is not active. Contact the platform administrator.",
            )
        return user

    return dependency


require_org_admin = require_org_roles("org_admin")
require_org_analyst = require_org_roles("org_admin", "org_analyst")
require_org_any = require_org_roles("org_admin", "org_analyst", "org_viewer")


def _record_step_up_failure(
    db: Session,
    user: User,
    request: Request,
    *,
    action: str,
    reason: str,
    count_attempt: bool = False,
) -> None:
    if count_attempt:
        settings = get_settings()
        user.failed_attempts += 1
        if user.failed_attempts >= settings.login_max_failures:
            user.locked_until = utcnow() + timedelta(minutes=settings.login_lockout_minutes)
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.step_up_failed",
        resource_type="user",
        resource_id=user.id,
        details={"action": action, "reason": reason},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()


def verify_step_up(
    db: Session,
    user: User,
    request: Request,
    *,
    current_password: str | None = None,
    totp_code: str | None = None,
    action: str,
) -> str:
    """Require the user's current password or a fresh, single-use TOTP code.

    Returns the verified method (``"totp"`` or ``"password"``).
    Never logs credential values.
    """
    now = utcnow()
    if user.locked_until is not None and user.locked_until > now:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account is temporarily locked after repeated verification failures.",
        )

    code = (totp_code or "").strip()
    password = current_password or ""
    if not code and not password:
        _record_step_up_failure(db, user, request, action=action, reason="missing_proof")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Step-up verification required. Provide current_password or a fresh totp_code.",
            headers={"X-Step-Up-Required": "password,totp"},
        )

    if code:
        if not user.mfa_enabled or not user.totp_secret:
            _record_step_up_failure(db, user, request, action=action, reason="mfa_not_enabled")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="TOTP MFA is not enabled on this account. Provide current_password instead.",
            )
        secret = decrypt_totp_secret(user.totp_secret)
        matched = verify_totp_counter(secret, code)
        if matched is None:
            _record_step_up_failure(
                db, user, request, action=action, reason="bad_totp", count_attempt=True
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Step-up verification failed: invalid TOTP code.",
            )
        if user.totp_last_counter is not None and matched <= user.totp_last_counter:
            _record_step_up_failure(
                db, user, request, action=action, reason="reused_totp", count_attempt=True
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="TOTP code has already been used. Wait for the next code.",
            )
        user.totp_last_counter = matched
        method = "totp"
    else:
        if not verify_password(password, user.hashed_password):
            _record_step_up_failure(
                db,
                user,
                request,
                action=action,
                count_attempt=True,
                reason="bad_password",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Step-up verification failed: current password is incorrect.",
            )
        method = "password"

    user.failed_attempts = 0
    user.locked_until = None
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="auth.step_up_verified",
        resource_type="user",
        resource_id=user.id,
        details={"action": action, "method": method},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.flush()
    return method
