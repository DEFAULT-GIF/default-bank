"""Threat intelligence and cross-module event correlation."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.utils import new_id
from app.detection.base import RuleHit
from app.models import SecurityEvent, ThreatIndicator

CORRELATION_SCORE = 80.0
CORRELATION_CONFIDENCE = 0.8


def find_active_indicator(db: Session, value: str) -> ThreatIndicator | None:
    return db.scalars(
        select(ThreatIndicator).where(
            ThreatIndicator.value == value.strip().lower(),
            ThreatIndicator.status == "active",
        )
    ).first()


def normalize_indicator(indicator_type: str, value: str) -> str:
    if indicator_type in ("domain", "ip", "email"):
        return value.strip().lower().rstrip(".")
    return value.strip()


def build_correlation_event(db: Session, event: SecurityEvent) -> SecurityEvent | None:
    """Create a correlation event when one entity appears in several modules."""
    settings = get_settings()
    if event.category == "correlation" or event.source_module in ("intelligence", "risk", "response", "audit", "recovery"):
        return None
    window = timedelta(minutes=settings.correlation_window_minutes)
    since = event.timestamp - window
    until = event.timestamp + timedelta(seconds=5)
    org_filter = (
        SecurityEvent.organization_id.is_(None)
        if event.organization_id is None
        else SecurityEvent.organization_id == event.organization_id
    )
    rows = list(
        db.scalars(
            select(SecurityEvent)
            .where(
                SecurityEvent.entity_id == event.entity_id,
                SecurityEvent.timestamp >= since,
                SecurityEvent.timestamp <= until,
                SecurityEvent.source_module != "intelligence",
                org_filter,
            )
            .order_by(SecurityEvent.timestamp.asc())
            .limit(200)
        ).all()
    )
    modules = sorted({row.source_module for row in rows})
    if len(rows) < settings.correlation_min_events or len(modules) < 2:
        return None

    existing = db.scalars(
        select(SecurityEvent).where(
            SecurityEvent.entity_id == event.entity_id,
            SecurityEvent.category == "correlation",
            SecurityEvent.timestamp >= since,
            SecurityEvent.timestamp <= until,
            org_filter,
        )
    ).first()
    if existing is not None:
        return None

    linked = [row.id for row in rows][-50:]
    synthetic = all(row.is_synthetic for row in rows)
    description = (
        f"{len(rows)} related events for {event.entity_id} across modules "
        f"{', '.join(modules)} within {settings.correlation_window_minutes} minutes."
    )
    return SecurityEvent(
        id=new_id(),
        timestamp=event.timestamp,
        source_module="intelligence",
        category="correlation",
        severity="high",
        entity_id=event.entity_id,
        title="Correlated activity across modules",
        description=description,
        metadata_={
            "event_ids": linked,
            "modules": modules,
            "event_count": len(rows),
            "window_minutes": settings.correlation_window_minutes,
            "trigger_event_id": event.id,
        },
        is_synthetic=synthetic,
        created_by="correlation-engine",
        organization_id=event.organization_id,
    )


def correlation_hits(event: SecurityEvent) -> list[RuleHit]:
    md: dict[str, Any] = event.metadata_ or {}
    modules = md.get("modules", [])
    count = md.get("event_count", 0)
    return [
        RuleHit(
            rule_id="INTL-CORR",
            title="Cross-module event correlation",
            description=event.description,
            score=CORRELATION_SCORE,
            confidence=CORRELATION_CONFIDENCE,
            factors=[
                {
                    "factor": "cross_module_correlation",
                    "weight": CORRELATION_SCORE,
                    "detail": f"{count} events across {len(modules)} modules ({', '.join(modules)}) for entity {event.entity_id}",
                }
            ],
        )
    ]


def entity_timeline(db: Session, entity_id: str, limit: int = 200) -> list[SecurityEvent]:
    return list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.entity_id == entity_id)
            .order_by(SecurityEvent.timestamp.desc())
            .limit(limit)
        ).all()
    )
