"""Unified event ingestion pipeline.

source -> EventIn validation -> normalisation -> storage -> detection rules ->
risk engine -> correlation -> incident management.
"""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.core.utils import new_id, to_naive_utc, utcnow
from app.detection.base import RuleHit
from app.detection.engine import evaluate_rules
from app.models import Incident, RiskAssessment, SecurityEvent
from app.modules.intelligence.service import build_correlation_event, correlation_hits
from app.modules.response.service import handle_event_incident
from app.modules.risk.service import assess_event
from app.schemas.schemas import EventIn


@dataclass
class IngestResult:
    event: SecurityEvent
    assessment: RiskAssessment
    hits: list[RuleHit]
    correlated: SecurityEvent | None = None
    incident: Incident | None = None


def ingest_event(
    db: Session,
    payload: EventIn,
    actor: str = "system",
    allow_correlation: bool = True,
    organization_id: str | None = None,
) -> IngestResult:
    timestamp = to_naive_utc(payload.timestamp) if payload.timestamp is not None else utcnow()
    event = SecurityEvent(
        id=payload.event_id or new_id(),
        timestamp=timestamp,
        received_at=utcnow(),
        source_module=payload.source_module,
        category=payload.category,
        severity=payload.severity,
        entity_id=payload.entity_id,
        title=payload.title or f"{payload.source_module}:{payload.category}",
        description=payload.description,
        metadata_=payload.metadata,
        is_synthetic=payload.is_synthetic,
        created_by=actor,
        organization_id=organization_id,
    )
    try:
        db.add(event)
        db.flush()

        hits = evaluate_rules(event, db)
        assessment = assess_event(db, event, hits)
        incident = handle_event_incident(db, event)

        correlated: SecurityEvent | None = None
        if allow_correlation:
            correlated = build_correlation_event(db, event)
            if correlated is not None:
                correlated.organization_id = organization_id
                db.add(correlated)
                db.flush()
                assess_event(db, correlated, correlation_hits(correlated))
                corr_incident = handle_event_incident(db, correlated)
                if corr_incident is not None:
                    incident = corr_incident
        db.commit()
    except Exception:
        db.rollback()
        raise
    return IngestResult(
        event=event,
        assessment=assessment,
        hits=hits,
        correlated=correlated,
        incident=incident,
    )
