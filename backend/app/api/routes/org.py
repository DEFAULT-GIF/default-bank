"""Organization portal routes for banks and offices.

Every query is scoped by the authenticated user's organization_id. Platform
accounts cannot use these routes, and organization accounts cannot use the
platform routes (see ``app.api.deps``).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_org_admin, require_org_analyst, require_org_any
from app.api.serializers import (
    assessment_out,
    event_out,
    incident_out,
    organization_out,
    user_out,
)
from app.core.database import get_db
from app.core.security import hash_password, password_policy_errors
from app.events.constants import MODULES
from app.events.pipeline import ingest_event
from app.models import Incident, IncidentAction, Organization, SecurityEvent, User
from app.modules.audit.service import record_audit
from app.schemas.schemas import EventIn, OrgUserCreate, OrgUserUpdate

router = APIRouter(prefix="/org", tags=["organization"])

OPEN_INCIDENT_STATUSES = ("open", "triaged", "investigating", "contained")


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _other_active_org_admins(db: Session, org_id: str, exclude_id: str) -> int:
    return int(
        db.scalar(
            select(func.count())
            .select_from(User)
            .where(
                User.organization_id == org_id,
                User.role == "org_admin",
                User.is_active.is_(True),
                User.id != exclude_id,
            )
        )
        or 0
    )


@router.get("/me")
def org_me(
    user: User = Depends(require_org_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    organization = db.get(Organization, user.organization_id)
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    org_id = user.organization_id
    total_events = int(
        db.scalar(
            select(func.count()).select_from(SecurityEvent).where(SecurityEvent.organization_id == org_id)
        )
        or 0
    )
    flagged_events = int(
        db.scalar(
            select(func.count())
            .select_from(SecurityEvent)
            .where(SecurityEvent.organization_id == org_id, SecurityEvent.risk_score >= 50)
        )
        or 0
    )
    open_incidents = int(
        db.scalar(
            select(func.count())
            .select_from(Incident)
            .where(Incident.organization_id == org_id, Incident.status.in_(OPEN_INCIDENT_STATUSES))
        )
        or 0
    )
    total_incidents = int(
        db.scalar(select(func.count()).select_from(Incident).where(Incident.organization_id == org_id))
        or 0
    )
    user_count = int(
        db.scalar(
            select(func.count()).select_from(User).where(User.organization_id == org_id)
        )
        or 0
    )
    latest_events = db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.organization_id == org_id)
        .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.received_at.desc())
        .limit(10)
    ).all()
    latest_incidents = db.scalars(
        select(Incident)
        .where(Incident.organization_id == org_id)
        .order_by(Incident.created_at.desc())
        .limit(5)
    ).all()
    return {
        "organization": organization_out(organization),
        "stats": {
            "total_events": total_events,
            "flagged_events": flagged_events,
            "open_incidents": open_incidents,
            "total_incidents": total_incidents,
            "users": user_count,
        },
        "latest_events": [event_out(item) for item in latest_events],
        "latest_incidents": [incident_out(item) for item in latest_incidents],
    }


@router.get("/events")
def org_events(
    module: str | None = Query(default=None),
    min_risk: float | None = Query(default=None, ge=0, le=100),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(require_org_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = [SecurityEvent.organization_id == user.organization_id]
    if module:
        if module not in MODULES:
            raise HTTPException(status_code=422, detail="Unknown module.")
        filters.append(SecurityEvent.source_module == module)
    if min_risk is not None:
        filters.append(SecurityEvent.risk_score >= min_risk)
    total = int(
        db.scalar(select(func.count()).select_from(SecurityEvent).where(*filters)) or 0
    )
    rows = db.scalars(
        select(SecurityEvent)
        .where(*filters)
        .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.received_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    pages = max(1, (total + page_size - 1) // page_size)
    return {
        "items": [event_out(item) for item in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
    }


@router.post("/events/ingest", status_code=201)
def org_ingest_event(
    payload: EventIn,
    request: Request,
    user: User = Depends(require_org_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = ingest_event(
        db,
        payload,
        actor=user.email,
        organization_id=user.organization_id,
    )
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.event.ingested",
        resource_type="event",
        resource_id=result.event.id,
        details={
            "organization_id": user.organization_id,
            "source_module": result.event.source_module,
            "category": result.event.category,
            "risk_score": result.event.risk_score,
            "is_synthetic": result.event.is_synthetic,
        },
        ip_address=_ip(request),
    )
    db.commit()
    return {
        "event": event_out(result.event),
        "assessment": assessment_out(result.assessment),
        "incident": incident_out(result.incident) if result.incident else None,
    }


@router.get("/incidents")
def org_incidents(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(require_org_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = [Incident.organization_id == user.organization_id]
    if status:
        filters.append(Incident.status == status)
    if severity:
        filters.append(Incident.severity == severity)
    total = int(
        db.scalar(select(func.count()).select_from(Incident).where(*filters)) or 0
    )
    rows = db.scalars(
        select(Incident)
        .where(*filters)
        .order_by(Incident.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    pages = max(1, (total + page_size - 1) // page_size)
    return {
        "items": [incident_out(item) for item in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
    }


@router.get("/incidents/{incident_id}")
def org_incident_detail(
    incident_id: str,
    user: User = Depends(require_org_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    incident = db.get(Incident, incident_id)
    if incident is None or incident.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Incident not found.")
    actions = db.scalars(
        select(IncidentAction)
        .where(IncidentAction.incident_id == incident.id)
        .order_by(IncidentAction.created_at.asc())
    ).all()
    event_ids = list(incident.event_ids or [])
    events = (
        list(
            db.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.id.in_(event_ids),
                    SecurityEvent.organization_id == user.organization_id,
                )
            ).all()
        )
        if event_ids
        else []
    )
    return incident_out(incident, actions=list(actions), events=events)


@router.get("/users")
def org_users(
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.scalars(
        select(User)
        .where(User.organization_id == user.organization_id)
        .order_by(User.created_at.asc())
    ).all()
    return {"items": [user_out(item) for item in rows], "total": len(rows)}


@router.post("/users", status_code=201)
def create_org_user(
    payload: OrgUserCreate,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    errors = password_policy_errors(payload.password)
    if errors:
        raise HTTPException(status_code=422, detail=" ".join(errors))
    existing = db.scalars(select(User).where(User.email == payload.email)).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="A user with this email already exists.")
    created = User(
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role=payload.role,
        is_active=True,
        organization_id=user.organization_id,
    )
    db.add(created)
    db.flush()
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.user.created",
        resource_type="user",
        resource_id=created.id,
        details={
            "email": created.email,
            "role": created.role,
            "organization_id": user.organization_id,
        },
        ip_address=_ip(request),
    )
    db.commit()
    return user_out(created)


@router.patch("/users/{user_id}")
def update_org_user(
    user_id: str,
    payload: OrgUserUpdate,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = db.get(User, user_id)
    if target is None or target.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="User not found.")
    changes: dict[str, Any] = {}
    if payload.role is not None and payload.role != target.role:
        if target.id == user.id:
            raise HTTPException(status_code=400, detail="You cannot change your own role.")
        changes["role"] = {"from": target.role, "to": payload.role}
    if payload.is_active is not None and payload.is_active != target.is_active:
        if target.id == user.id and payload.is_active is False:
            raise HTTPException(status_code=400, detail="You cannot disable your own account.")
        changes["is_active"] = {"from": target.is_active, "to": payload.is_active}
    if payload.full_name is not None and payload.full_name != target.full_name:
        changes["full_name"] = payload.full_name

    if (
        "role" in changes
        and target.role == "org_admin"
        and changes["role"]["to"] != "org_admin"
        and target.is_active
        and _other_active_org_admins(db, user.organization_id, target.id) < 1
    ):
        raise HTTPException(status_code=400, detail="At least one active organization administrator is required.")
    if (
        "is_active" in changes
        and changes["is_active"]["to"] is False
        and target.role == "org_admin"
        and _other_active_org_admins(db, user.organization_id, target.id) < 1
    ):
        raise HTTPException(status_code=400, detail="At least one active organization administrator is required.")

    if payload.role is not None:
        target.role = payload.role
    if payload.is_active is not None:
        target.is_active = payload.is_active
    if payload.full_name is not None:
        target.full_name = payload.full_name
    if "role" in changes or "is_active" in changes:
        target.token_version += 1
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.user.updated",
        resource_type="user",
        resource_id=target.id,
        details={"changes": changes, "organization_id": user.organization_id},
        ip_address=_ip(request),
    )
    db.commit()
    return user_out(target)
