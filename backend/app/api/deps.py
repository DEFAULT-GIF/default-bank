"""Authentication and role-based access control dependencies."""
from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import decode_access_token
from app.core.utils import utcnow
from app.models import Organization, SessionRecord, User

bearer_scheme = HTTPBearer(auto_error=False)


def unauthorized(detail: str = "Authentication required.") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_token_claims(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized()
    claims = decode_access_token(credentials.credentials)
    if claims is None:
        raise unauthorized("Token is invalid or expired.")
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
