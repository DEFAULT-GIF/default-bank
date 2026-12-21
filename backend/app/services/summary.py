"""Aggregation helpers shared by dashboard and module summary endpoints."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.utils import iso_z, utcnow
from app.events.constants import MODULES
from app.models import RiskAssessment, SecurityEvent


def _group_counts(db: Session, column: Any, module: str | None = None) -> dict[str, int]:
    stmt = select(column, func.count()).select_from(SecurityEvent)
    if module:
        stmt = stmt.where(SecurityEvent.source_module == module)
    rows = db.execute(stmt.group_by(column)).all()
    return {str(key): int(count) for key, count in rows}


def hourly_timeline(db: Session, hours: int = 24, module: str | None = None) -> list[dict[str, Any]]:
    now = utcnow().replace(minute=0, second=0, microsecond=0)
    start = now - timedelta(hours=hours - 1)
    stmt = select(SecurityEvent.timestamp).where(SecurityEvent.timestamp >= start)
    if module:
        stmt = stmt.where(SecurityEvent.source_module == module)
    buckets: dict[str, int] = {}
    for index in range(hours):
        key = (start + timedelta(hours=index)).strftime("%Y-%m-%dT%H:00")
        buckets[key] = 0
    for ts in db.scalars(stmt).all():
        key = ts.strftime("%Y-%m-%dT%H:00")
        if key in buckets:
            buckets[key] += 1
    return [{"hour": key, "count": count} for key, count in buckets.items()]


def module_summary(db: Session, module: str) -> dict[str, Any]:
    if module not in MODULES:
        raise ValueError(f"Unknown module '{module}'.")
    now = utcnow()
    base = select(func.count()).select_from(SecurityEvent).where(SecurityEvent.source_module == module)
    total = int(db.scalar(base) or 0)
    last_24h = int(
        db.scalar(base.where(SecurityEvent.timestamp >= now - timedelta(hours=24))) or 0
    )
    flagged = int(
        db.scalar(base.where(SecurityEvent.risk_score >= 50)) or 0
    )
    synthetic = int(db.scalar(base.where(SecurityEvent.is_synthetic.is_(True))) or 0)
    avg_risk = db.scalar(
        select(func.avg(SecurityEvent.risk_score)).where(
            SecurityEvent.source_module == module, SecurityEvent.risk_score > 0
        )
    )
    top_rules_rows = db.execute(
        select(SecurityEvent.rule_id, func.count(), func.max(SecurityEvent.risk_score))
        .where(SecurityEvent.source_module == module, SecurityEvent.rule_id.is_not(None))
        .group_by(SecurityEvent.rule_id)
        .order_by(func.count().desc())
        .limit(5)
    ).all()
    top_entities_rows = db.execute(
        select(SecurityEvent.entity_id, func.max(SecurityEvent.risk_score), func.count())
        .where(SecurityEvent.source_module == module, SecurityEvent.risk_score > 0)
        .group_by(SecurityEvent.entity_id)
        .order_by(func.max(SecurityEvent.risk_score).desc())
        .limit(5)
    ).all()
    latest = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.source_module == module)
            .order_by(SecurityEvent.timestamp.desc())
            .limit(5)
        ).all()
    )
    return {
        "module": module,
        "total": total,
        "last_24h": last_24h,
        "flagged": flagged,
        "synthetic": synthetic,
        "real": total - synthetic,
        "avg_risk_score": round(float(avg_risk), 1) if avg_risk is not None else 0.0,
        "by_severity": _group_counts(db, SecurityEvent.severity, module),
        "by_category": _group_counts(db, SecurityEvent.category, module),
        "by_status": _group_counts(db, SecurityEvent.investigation_status, module),
        "top_rules": [
            {"rule_id": rule_id, "count": int(count), "max_risk": float(max_risk)}
            for rule_id, count, max_risk in top_rules_rows
        ],
        "top_entities": [
            {"entity_id": entity_id, "max_risk": float(max_risk), "events": int(count)}
            for entity_id, max_risk, count in top_entities_rows
        ],
        "timeline": hourly_timeline(db, 24, module),
        "latest_events": [
            {
                "id": item.id,
                "timestamp": iso_z(item.timestamp),
                "category": item.category,
                "severity": item.severity,
                "entity_id": item.entity_id,
                "title": item.title,
                "risk_score": item.risk_score,
                "rule_id": item.rule_id,
                "is_synthetic": item.is_synthetic,
            }
            for item in latest
        ],
    }


def risk_distribution(db: Session) -> dict[str, int]:
    rows = db.execute(
        select(RiskAssessment.level, func.count()).group_by(RiskAssessment.level)
    ).all()
    return {str(level): int(count) for level, count in rows}
