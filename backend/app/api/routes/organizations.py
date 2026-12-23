"""Platform administration of organizations (banks and offices)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.api.serializers import organization_out, user_out
from app.core.database import get_db
from app.core.utils import utcnow
from app.core.client_ip import get_client_ip
from app.events.constants import ORG_STATUSES
from app.models import Organization, User
from app.modules.audit.service import record_audit
from app.schemas.schemas import OrganizationUpdate

router = APIRouter(prefix="/organizations", tags=["organizations"])


def _ip(request: Request) -> str:
    return get_client_ip(request)


def _org_out(db: Session, organization: Organization) -> dict[str, Any]:
    data = organization_out(organization)
    data["user_count"] = int(
        db.scalar(
            select(func.count())
            .select_from(User)
            .where(User.organization_id == organization.id)
        )
        or 0
    )
    return data


@router.get("")
def list_organizations(
    status: str | None = Query(default=None),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Organization).order_by(Organization.created_at.desc())
    if status:
        if status not in ORG_STATUSES:
            raise HTTPException(status_code=422, detail="Unknown organization status.")
        stmt = stmt.where(Organization.status == status)
    rows = list(db.scalars(stmt).all())
    return {"items": [_org_out(db, row) for row in rows], "total": len(rows)}


@router.get("/{org_id}")
def get_organization(
    org_id: str,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    organization = db.get(Organization, org_id)
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    data = _org_out(db, organization)
    users = db.scalars(
        select(User)
        .where(User.organization_id == organization.id)
        .order_by(User.created_at.asc())
    ).all()
    data["users"] = [user_out(item) for item in users]
    return data


@router.patch("/{org_id}")
def update_organization(
    org_id: str,
    payload: OrganizationUpdate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    organization = db.get(Organization, org_id)
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    previous_status = organization.status
    activated = 0
    deactivated = 0
    if payload.status is not None and payload.status != organization.status:
        organization.status = payload.status
        if payload.status == "active":
            organization.approved_at = utcnow()
            organization.approved_by = admin.email
            waiting_admins = db.scalars(
                select(User).where(
                    User.organization_id == organization.id,
                    User.role == "org_admin",
                    User.is_active.is_(False),
                )
            ).all()
            for item in waiting_admins:
                item.is_active = True
                activated += 1
        elif payload.status in ("suspended", "rejected"):
            active_users = db.scalars(
                select(User).where(
                    User.organization_id == organization.id,
                    User.is_active.is_(True),
                )
            ).all()
            for item in active_users:
                item.is_active = False
                item.token_version += 1
                deactivated += 1
    if payload.notes is not None:
        organization.notes = payload.notes
    organization.updated_at = utcnow()
    record_audit(
        db,
        actor=admin.email,
        actor_role=admin.role,
        action="organization.updated",
        resource_type="organization",
        resource_id=organization.id,
        details={
            "from": previous_status,
            "to": organization.status,
            "activated_users": activated,
            "deactivated_users": deactivated,
            "notes_changed": payload.notes is not None,
        },
        ip_address=_ip(request),
    )
    db.commit()
    return _org_out(db, organization)
