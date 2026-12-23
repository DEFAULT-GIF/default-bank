"""RESPONSE module routes: incident workflow and approved actions."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst, require_any
from app.api.serializers import incident_out
from app.core.database import get_db
from app.core.utils import utcnow
from app.core.client_ip import get_client_ip
from app.events.constants import INCIDENT_STATUSES
from app.models import Incident, IncidentAction, SecurityEvent, User
from app.modules.audit.service import record_audit
from app.modules.response.service import (
    CONSEQUENTIAL_ACTION_NOTE,
    create_incident,
    decide_action,
    execute_action,
    recommendations_for,
    request_action,
)
from app.schemas.schemas import ActionCreate, ActionDecision, IncidentCreate, IncidentUpdate

router = APIRouter(prefix="/incidents", tags=["response"])


def _ip(request: Request) -> str:
    return get_client_ip(request)


def _get_incident(db: Session, incident_id: str) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return incident


@router.get("")
def list_incidents(
    status: str | None = None,
    severity: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    user: User = Depends(require_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = []
    if status:
        filters.append(Incident.status == status)
    if severity:
        filters.append(Incident.severity == severity)
    if q:
        pattern = f"%{q.lower()}%"
        filters.append(
            or_(
                func.lower(Incident.title).like(pattern),
                func.lower(Incident.incident_number).like(pattern),
                func.lower(Incident.entity_id).like(pattern),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(Incident).where(*filters)) or 0)
    rows = db.scalars(
        select(Incident)
        .where(*filters)
        .order_by(Incident.updated_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    ids = [row.id for row in rows]
    actions_by_incident: dict[str, list[IncidentAction]] = {incident_id: [] for incident_id in ids}
    if ids:
        for action in db.scalars(select(IncidentAction).where(IncidentAction.incident_id.in_(ids))).all():
            actions_by_incident[action.incident_id].append(action)
    return {
        "items": [incident_out(row, actions=actions_by_incident.get(row.id, [])) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, (total + page_size - 1) // page_size),
    }


@router.post("", status_code=201)
def create_manual(
    payload: IncidentCreate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    evidence: list[dict[str, Any]] = []
    for event_id in payload.event_ids[:100]:
        event = db.get(SecurityEvent, event_id)
        if event is not None:
            evidence.append(
                {
                    "event_id": event.id,
                    "title": event.title,
                    "category": event.category,
                    "source_module": event.source_module,
                    "risk_score": event.risk_score,
                    "rule_id": event.rule_id,
                }
            )
    incident = create_incident(
        db,
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        classification=payload.classification,
        entity_id=payload.entity_id,
        event_ids=payload.event_ids[:100],
        risk_score=max([item["risk_score"] for item in evidence], default=0.0),
        recommendations=recommendations_for("intelligence"),
        evidence=evidence,
    )
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="incident.created",
        resource_type="incident",
        resource_id=incident.id,
        details={"incident_number": incident.incident_number, "severity": incident.severity},
        ip_address=_ip(request),
    )
    db.commit()
    return incident_out(incident, actions=[])


@router.get("/{incident_id}")
def get_incident(
    incident_id: str,
    user: User = Depends(require_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    incident = _get_incident(db, incident_id)
    actions = list(
        db.scalars(
            select(IncidentAction).where(IncidentAction.incident_id == incident.id).order_by(IncidentAction.created_at.asc())
        ).all()
    )
    events = []
    if incident.event_ids:
        events = list(db.scalars(select(SecurityEvent).where(SecurityEvent.id.in_(incident.event_ids))).all())
    return incident_out(incident, actions=actions, events=events)


@router.patch("/{incident_id}")
def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    incident = _get_incident(db, incident_id)
    changes: dict[str, Any] = {}
    if payload.status is not None and payload.status != incident.status:
        if payload.status not in INCIDENT_STATUSES:
            raise HTTPException(status_code=422, detail="Invalid incident status.")
        changes["status"] = {"from": incident.status, "to": payload.status}
        incident.status = payload.status
        incident.closed_at = utcnow() if payload.status in ("resolved", "closed") else None
    if payload.severity is not None and payload.severity != incident.severity:
        changes["severity"] = {"from": incident.severity, "to": payload.severity}
        incident.severity = payload.severity
    if payload.assigned_to is not None:
        assignee = payload.assigned_to.strip().lower()
        if assignee:
            target = db.scalars(select(User).where(User.email == assignee, User.is_active.is_(True))).first()
            if target is None:
                raise HTTPException(status_code=422, detail="Assignee must be an active user email.")
        if assignee != (incident.assigned_to or ""):
            changes["assigned_to"] = {"from": incident.assigned_to, "to": assignee or None}
            incident.assigned_to = assignee or None
    if payload.description is not None and payload.description != incident.description:
        changes["description"] = "updated"
        incident.description = payload.description
    incident.updated_at = utcnow()
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="incident.updated",
        resource_type="incident",
        resource_id=incident.id,
        details={"changes": changes},
        ip_address=_ip(request),
    )
    db.commit()
    return incident_out(incident)


@router.post("/{incident_id}/actions", status_code=201)
def create_action(
    incident_id: str,
    payload: ActionCreate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    incident = _get_incident(db, incident_id)
    action = request_action(
        db,
        incident,
        action_type=payload.action_type,
        description=payload.description,
        actor=user.email,
    )
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="incident.action_requested",
        resource_type="incident_action",
        resource_id=action.id,
        details={"incident_id": incident.id, "action_type": action.action_type},
        ip_address=_ip(request),
    )
    db.commit()
    return {
        "action": {
            "id": action.id,
            "incident_id": action.incident_id,
            "action_type": action.action_type,
            "description": action.description,
            "status": action.status,
            "requested_by": action.requested_by,
        },
        "note": CONSEQUENTIAL_ACTION_NOTE,
    }


@router.post("/{incident_id}/actions/{action_id}/decision")
def decision(
    incident_id: str,
    action_id: str,
    payload: ActionDecision,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    incident = _get_incident(db, incident_id)
    action = db.get(IncidentAction, action_id)
    if action is None or action.incident_id != incident.id:
        raise HTTPException(status_code=404, detail="Action not found for this incident.")
    if action.requested_by == admin.email:
        raise HTTPException(
            status_code=403,
            detail="Four-eyes rule: the requester cannot approve their own action.",
        )
    try:
        action = decide_action(db, action, approve=payload.approve, note=payload.note, approver=admin.email)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    record_audit(
        db,
        actor=admin.email,
        actor_role=admin.role,
        action="incident.action_approved" if payload.approve else "incident.action_rejected",
        resource_type="incident_action",
        resource_id=action.id,
        details={"incident_id": incident.id, "action_type": action.action_type, "note": payload.note},
        ip_address=_ip(request),
    )
    db.commit()
    return incident_out(_get_incident(db, incident_id), actions=list(db.scalars(select(IncidentAction).where(IncidentAction.incident_id == incident_id)).all()))


@router.post("/{incident_id}/actions/{action_id}/execute")
def execute(
    incident_id: str,
    action_id: str,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    incident = _get_incident(db, incident_id)
    action = db.get(IncidentAction, action_id)
    if action is None or action.incident_id != incident.id:
        raise HTTPException(status_code=404, detail="Action not found for this incident.")
    try:
        action = execute_action(db, action, executor=admin.email)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    record_audit(
        db,
        actor=admin.email,
        actor_role=admin.role,
        action="incident.action_executed",
        resource_type="incident_action",
        resource_id=action.id,
        details={"incident_id": incident.id, "action_type": action.action_type, "simulation": True},
        ip_address=_ip(request),
    )
    db.commit()
    return {
        "action_id": action.id,
        "status": action.status,
        "executed_at": action.executed_at.isoformat() + "Z" if action.executed_at else None,
        "note": CONSEQUENTIAL_ACTION_NOTE,
    }
