"""Event ingestion, search and module summaries."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import require_analyst, require_any
from app.api.serializers import assessment_out, event_out, incident_out
from app.core.database import get_db
from app.core.utils import to_naive_utc
from app.events.constants import MODULES
from app.events.pipeline import ingest_event
from app.models import Incident, RiskAssessment, SecurityEvent, User
from app.modules.audit.service import record_audit
from app.schemas.schemas import EventIn, EventStatusUpdate
from app.services.summary import module_summary

router = APIRouter(tags=["events"])


@router.post("/events/ingest", status_code=201)
def ingest(
    payload: EventIn,
    request: Request,
    actor: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = ingest_event(db, payload, actor=actor.email)
    record_audit(
        db,
        actor=actor.email,
        actor_role=actor.role,
        action="event.ingested",
        resource_type="event",
        resource_id=result.event.id,
        details={
            "source_module": result.event.source_module,
            "category": result.event.category,
            "risk_score": result.event.risk_score,
            "is_synthetic": result.event.is_synthetic,
        },
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return {
        "event": event_out(result.event),
        "assessment": assessment_out(result.assessment),
        "correlated_event": event_out(result.correlated) if result.correlated else None,
        "incident": incident_out(result.incident) if result.incident else None,
    }


@router.get("/events")
def list_events(
    module: str | None = Query(default=None),
    category: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    entity_id: str | None = Query(default=None),
    synthetic: bool | None = Query(default=None),
    min_risk: float | None = Query(default=None, ge=0, le=100),
    q: str | None = Query(default=None, max_length=200),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(require_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = []
    if module:
        if module not in MODULES:
            raise HTTPException(status_code=422, detail="Unknown module.")
        filters.append(SecurityEvent.source_module == module)
    if category:
        filters.append(SecurityEvent.category == category)
    if severity:
        filters.append(SecurityEvent.severity == severity)
    if status:
        filters.append(SecurityEvent.investigation_status == status)
    if entity_id:
        filters.append(SecurityEvent.entity_id == entity_id)
    if synthetic is not None:
        filters.append(SecurityEvent.is_synthetic.is_(synthetic))
    if min_risk is not None:
        filters.append(SecurityEvent.risk_score >= min_risk)
    if q:
        pattern = f"%{q.lower()}%"
        filters.append(
            or_(
                func.lower(SecurityEvent.title).like(pattern),
                func.lower(SecurityEvent.description).like(pattern),
                func.lower(SecurityEvent.entity_id).like(pattern),
                func.lower(SecurityEvent.rule_id).like(pattern),
            )
        )
    if start:
        filters.append(SecurityEvent.timestamp >= to_naive_utc(start))
    if end:
        filters.append(SecurityEvent.timestamp <= to_naive_utc(end))

    total = int(db.scalar(select(func.count()).select_from(SecurityEvent).where(*filters)) or 0)
    rows = db.scalars(
        select(SecurityEvent)
        .where(*filters)
        .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.received_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    pages = max(1, (total + page_size - 1) // page_size)
    return {
        "items": [event_out(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
    }


@router.get("/events/{event_id}")
def get_event(
    event_id: str,
    user: User = Depends(require_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    event = db.get(SecurityEvent, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found.")
    assessment = db.scalars(
        select(RiskAssessment).where(RiskAssessment.event_id == event.id).order_by(RiskAssessment.created_at.desc()).limit(1)
    ).first()
    incidents = db.scalars(select(Incident)).all()
    related = [item for item in incidents if event.id in (item.event_ids or [])]
    return {
        "event": event_out(event),
        "assessment": assessment_out(assessment) if assessment else None,
        "incidents": [incident_out(item) for item in related],
    }


@router.patch("/events/{event_id}/status")
def update_event_status(
    event_id: str,
    payload: EventStatusUpdate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    event = db.get(SecurityEvent, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found.")
    previous = event.investigation_status
    event.investigation_status = payload.investigation_status
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="event.status_changed",
        resource_type="event",
        resource_id=event.id,
        details={"from": previous, "to": event.investigation_status},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return event_out(event)


@router.get("/modules/{module}/summary")
def get_module_summary(
    module: str,
    user: User = Depends(require_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        return module_summary(db, module)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
