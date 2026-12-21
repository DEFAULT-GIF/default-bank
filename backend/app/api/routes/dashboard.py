"""Dashboard overview aggregation from real backend data."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_any
from app.api.serializers import event_out, incident_out
from app.core.database import get_db
from app.core.utils import utcnow
from app.models import Incident, RiskAssessment, SecurityEvent, User
from app.services.summary import hourly_timeline, risk_distribution

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview")
def overview(user: User = Depends(require_any), db: Session = Depends(get_db)) -> dict[str, Any]:
    now = utcnow()
    last_24h = now - timedelta(hours=24)
    event_base = select(func.count()).select_from(SecurityEvent)

    total_events = int(db.scalar(event_base) or 0)
    events_24h = int(db.scalar(event_base.where(SecurityEvent.timestamp >= last_24h)) or 0)
    synthetic_events = int(db.scalar(event_base.where(SecurityEvent.is_synthetic.is_(True))) or 0)
    flagged_events = int(db.scalar(event_base.where(SecurityEvent.risk_score >= 50)) or 0)
    critical_events = int(db.scalar(event_base.where(SecurityEvent.severity == "critical")) or 0)
    avg_risk = db.scalar(
        select(func.avg(SecurityEvent.risk_score)).where(SecurityEvent.risk_score > 0)
    )
    open_statuses = ("open", "triaged", "investigating", "contained")
    open_incidents = int(
        db.scalar(
            select(func.count()).select_from(Incident).where(Incident.status.in_(open_statuses))
        )
        or 0
    )
    total_incidents = int(db.scalar(select(func.count()).select_from(Incident)) or 0)
    critical_incidents = int(
        db.scalar(
            select(func.count())
            .select_from(Incident)
            .where(Incident.severity == "critical", Incident.status.in_(open_statuses))
        )
        or 0
    )

    by_severity = {
        str(k): int(v)
        for k, v in db.execute(
            select(SecurityEvent.severity, func.count()).group_by(SecurityEvent.severity)
        ).all()
    }
    by_module = {
        str(k): int(v)
        for k, v in db.execute(
            select(SecurityEvent.source_module, func.count()).group_by(SecurityEvent.source_module)
        ).all()
    }
    incidents_by_status = {
        str(k): int(v)
        for k, v in db.execute(
            select(Incident.status, func.count()).group_by(Incident.status)
        ).all()
    }
    top_entities_rows = db.execute(
        select(SecurityEvent.entity_id, func.max(SecurityEvent.risk_score), func.count())
        .where(SecurityEvent.risk_score > 0)
        .group_by(SecurityEvent.entity_id)
        .order_by(func.max(SecurityEvent.risk_score).desc())
        .limit(6)
    ).all()
    latest_events = db.scalars(
        select(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(8)
    ).all()
    latest_incidents = db.scalars(
        select(Incident).order_by(Incident.created_at.desc()).limit(5)
    ).all()
    labeled = db.scalars(select(RiskAssessment).where(RiskAssessment.is_false_positive.is_not(None))).all()
    fps = sum(1 for item in labeled if item.is_false_positive)

    return {
        "generated_at": now.isoformat() + "Z",
        "total_events": total_events,
        "events_last_24h": events_24h,
        "synthetic_events": synthetic_events,
        "real_events": total_events - synthetic_events,
        "flagged_events": flagged_events,
        "critical_events": critical_events,
        "avg_risk_score": round(float(avg_risk), 1) if avg_risk is not None else 0.0,
        "open_incidents": open_incidents,
        "total_incidents": total_incidents,
        "critical_incidents": critical_incidents,
        "by_severity": by_severity,
        "by_module": by_module,
        "incidents_by_status": incidents_by_status,
        "risk_distribution": risk_distribution(db),
        "timeline": hourly_timeline(db, 24),
        "top_entities": [
            {"entity_id": entity, "max_risk": float(risk), "events": int(count)}
            for entity, risk, count in top_entities_rows
        ],
        "latest_events": [event_out(item) for item in latest_events],
        "latest_incidents": [incident_out(item) for item in latest_incidents],
        "feedback": {"labeled": len(labeled), "false_positives": fps},
    }
