"""Authentication and role-based access control dependencies."""
from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
import hmac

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
    hash_user_agent,
    verify_csrf_token,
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
    request.state.session_from_cookie = from_cookie
    return claims


def get_current_user(
    request: Request,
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
    now = utcnow()
    if session is None or session.revoked_at is not None or session.expires_at < now:
        raise unauthorized("Session has ended. Log in again.")

    ip = request.client.host if request.client else "unknown"
    from_cookie = bool(getattr(request.state, "session_from_cookie", False))
    if from_cookie:
        expected_ua_hash = session.user_agent_hash or hash_user_agent(session.user_agent)
        actual_ua_hash = hash_user_agent(request.headers.get("user-agent"))
        if not hmac.compare_digest(expected_ua_hash, actual_ua_hash):
            session.revoked_at = now
            record_audit(
                db,
                actor=user.email,
                actor_role=user.role,
                action="auth.session_ua_mismatch",
                resource_type="session",
                resource_id=session.id,
                details={
                    "expected_ua_hash": expected_ua_hash[:16],
                    "actual_ua_hash": actual_ua_hash[:16],
                },
                ip_address=ip,
            )
            db.commit()
            raise unauthorized("Session binding check failed. Log in again.")

    idle_minutes = get_settings().session_idle_timeout_minutes
    if idle_minutes > 0 and session.last_seen_at is not None:
        if session.last_seen_at < now - timedelta(minutes=idle_minutes):
            session.revoked_at = now
            record_audit(
                db,
                actor=user.email,
                actor_role=user.role,
                action="auth.session_idle_timeout",
                resource_type="session",
                resource_id=session.id,
                details={"idle_timeout_minutes": idle_minutes},
                ip_address=ip,
            )
            db.commit()
            raise unauthorized("Session timed out due to inactivity. Log in again.")

    if session.last_seen_at is None or (now - session.last_seen_at).total_seconds() >= 1:
        session.last_seen_at = now
        db.commit()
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
