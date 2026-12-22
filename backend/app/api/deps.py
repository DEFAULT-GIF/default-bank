"""Authentication and role-based access control dependencies."""
from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    decode_access_token,
    verify_csrf_token,
)
from app.core.utils import utcnow
from app.models import Organization, SessionRecord, User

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
