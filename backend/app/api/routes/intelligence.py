"""INTELLIGENCE module routes: threat indicators and entity timelines."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import require_analyst, require_any
from app.api.serializers import event_out, indicator_out
from app.core.database import get_db
from app.core.utils import iso_z
from app.models import SecurityEvent, ThreatIndicator, User
from app.modules.audit.service import record_audit
from app.modules.intelligence.service import entity_timeline, normalize_indicator
from app.schemas.schemas import IndicatorCreate

router = APIRouter(prefix="/intelligence", tags=["intelligence"])


@router.get("/indicators")
def list_indicators(
    indicator_type: str | None = None,
    status: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(require_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = []
    if indicator_type:
        filters.append(ThreatIndicator.indicator_type == indicator_type)
    if status:
        filters.append(ThreatIndicator.status == status)
    if q:
        pattern = f"%{q.lower()}%"
        filters.append(
            or_(
                func.lower(ThreatIndicator.value).like(pattern),
                func.lower(ThreatIndicator.description).like(pattern),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(ThreatIndicator).where(*filters)) or 0)
    rows = db.scalars(
        select(ThreatIndicator)
        .where(*filters)
        .order_by(ThreatIndicator.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return {
        "items": [indicator_out(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, (total + page_size - 1) // page_size),
    }


@router.post("/indicators", status_code=201)
def create_indicator(
    payload: IndicatorCreate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    value = normalize_indicator(payload.indicator_type, payload.value)
    existing = db.scalars(select(ThreatIndicator).where(func.lower(ThreatIndicator.value) == value.lower())).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="An indicator with this value already exists.")
    indicator = ThreatIndicator(
        indicator_type=payload.indicator_type,
        value=value,
        source=payload.source,
        confidence=payload.confidence,
        description=payload.description,
        tags=payload.tags,
        status="active",
    )
    db.add(indicator)
    db.flush()
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="intelligence.indicator_created",
        resource_type="indicator",
        resource_id=indicator.id,
        details={"type": indicator.indicator_type, "value": indicator.value},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return indicator_out(indicator)


@router.delete("/indicators/{indicator_id}")
def retire_indicator(
    indicator_id: str,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    indicator = db.get(ThreatIndicator, indicator_id)
    if indicator is None:
        raise HTTPException(status_code=404, detail="Indicator not found.")
    indicator.status = "retired"
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="intelligence.indicator_retired",
        resource_type="indicator",
        resource_id=indicator.id,
        details={"value": indicator.value},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return indicator_out(indicator)


@router.get("/entities/{entity_id}/timeline")
def timeline(
    entity_id: str,
    user: User = Depends(require_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    events = entity_timeline(db, entity_id)
    modules = sorted({item.source_module for item in events})
    return {
        "entity_id": entity_id,
        "event_count": len(events),
        "modules": modules,
        "first_seen": iso_z(events[-1].timestamp) if events else None,
        "last_seen": iso_z(events[0].timestamp) if events else None,
        "events": [event_out(item) for item in events],
    }
