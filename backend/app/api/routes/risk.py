"""RISK module routes: explainable assessments, rule weights and metrics."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst, require_any
from app.api.serializers import assessment_out
from app.core.database import get_db
from app.core.utils import iso_z
from app.detection.rules import CORRELATION_RULE, RULES
from app.models import RiskAssessment, RuleWeight, SecurityEvent, User
from app.modules.audit.service import record_audit
from app.modules.risk.service import risk_metrics, seed_rule_weights
from app.schemas.schemas import FeedbackIn, RuleWeightUpdate
from app.services.summary import risk_distribution

router = APIRouter(prefix="/risk", tags=["risk"])


@router.get("/overview")
def risk_overview(user: User = Depends(require_any), db: Session = Depends(get_db)) -> dict[str, Any]:
    assessments = db.scalars(
        select(RiskAssessment).order_by(RiskAssessment.created_at.desc()).limit(3000)
    ).all()
    rule_counts: dict[str, dict[str, Any]] = {}
    for assessment in assessments:
        for factor in assessment.factors or []:
            rule_id = factor.get("rule_id", "unknown")
            entry = rule_counts.setdefault(
                rule_id,
                {"rule_id": rule_id, "title": factor.get("title", ""), "count": 0, "max_score": 0.0},
            )
            entry["count"] += 1
            entry["max_score"] = max(entry["max_score"], float(factor.get("score", 0.0)))
    top_rules = sorted(rule_counts.values(), key=lambda item: (item["count"], item["max_score"]), reverse=True)[:10]
    recent: list[dict[str, Any]] = []
    for assessment in assessments[:10]:
        event = db.get(SecurityEvent, assessment.event_id)
        if event is None:
            continue
        recent.append(
            {
                "assessment": assessment_out(assessment),
                "event": {
                    "id": event.id,
                    "title": event.title,
                    "source_module": event.source_module,
                    "category": event.category,
                    "entity_id": event.entity_id,
                    "severity": event.severity,
                    "timestamp": iso_z(event.timestamp),
                    "is_synthetic": event.is_synthetic,
                },
            }
        )
    return {
        "distribution": risk_distribution(db),
        "metrics": risk_metrics(db),
        "top_rules": top_rules,
        "recent": recent,
        "rule_count": len(RULES) + 1,
    }


@router.get("/assessments")
def list_assessments(
    level: str | None = None,
    false_positive: bool | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(require_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = []
    if level:
        filters.append(RiskAssessment.level == level)
    if false_positive is not None:
        filters.append(RiskAssessment.is_false_positive.is_(false_positive))
    total = int(db.scalar(select(func.count()).select_from(RiskAssessment).where(*filters)) or 0)
    rows = db.scalars(
        select(RiskAssessment)
        .where(*filters)
        .order_by(RiskAssessment.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    items: list[dict[str, Any]] = []
    for assessment in rows:
        event = db.get(SecurityEvent, assessment.event_id)
        items.append(
            {
                "assessment": assessment_out(assessment),
                "event": {
                    "id": event.id,
                    "title": event.title,
                    "source_module": event.source_module,
                    "category": event.category,
                    "entity_id": event.entity_id,
                    "severity": event.severity,
                    "timestamp": iso_z(event.timestamp),
                    "risk_score": event.risk_score,
                    "is_synthetic": event.is_synthetic,
                }
                if event
                else None,
            }
        )
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, (total + page_size - 1) // page_size),
    }


@router.post("/assessments/{assessment_id}/feedback")
def feedback(
    assessment_id: str,
    payload: FeedbackIn,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assessment = db.get(RiskAssessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    assessment.is_false_positive = payload.is_false_positive
    assessment.feedback_note = payload.note
    assessment.feedback_by = user.email
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="risk.feedback_recorded",
        resource_type="assessment",
        resource_id=assessment.id,
        details={"is_false_positive": payload.is_false_positive},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return assessment_out(assessment)


@router.get("/rules")
def list_rules(user: User = Depends(require_any), db: Session = Depends(get_db)) -> dict[str, Any]:
    seed_rule_weights(db)
    weights = {row.rule_id: row for row in db.scalars(select(RuleWeight)).all()}
    definitions = [*RULES, CORRELATION_RULE]
    items = []
    for rule in definitions:
        row = weights.get(rule.id)
        items.append(
            {
                "rule_id": rule.id,
                "module": rule.module,
                "title": rule.title,
                "description": rule.description,
                "categories": list(rule.categories or ()),
                "weight": row.weight if row else 1.0,
                "enabled": row.enabled if row else True,
            }
        )
    return {"items": items}


@router.patch("/rules/{rule_id}")
def update_rule(
    rule_id: str,
    payload: RuleWeightUpdate,
    request: Request,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    known = {rule.id: rule for rule in [*RULES, CORRELATION_RULE]}
    if rule_id not in known:
        raise HTTPException(status_code=404, detail="Rule not found.")
    seed_rule_weights(db)
    row = db.get(RuleWeight, rule_id)
    if row is None:
        row = RuleWeight(rule_id=rule_id, title=known[rule_id].title)
        db.add(row)
    changes: dict[str, Any] = {}
    if payload.weight is not None and payload.weight != row.weight:
        changes["weight"] = {"from": row.weight, "to": payload.weight}
        row.weight = payload.weight
    if payload.enabled is not None and payload.enabled != row.enabled:
        changes["enabled"] = {"from": row.enabled, "to": payload.enabled}
        row.enabled = payload.enabled
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="risk.rule_updated",
        resource_type="rule",
        resource_id=rule_id,
        details={"changes": changes},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return {
        "rule_id": row.rule_id,
        "title": row.title,
        "weight": row.weight,
        "enabled": row.enabled,
    }


@router.get("/metrics")
def metrics(user: User = Depends(require_any), db: Session = Depends(get_db)) -> dict[str, Any]:
    return {"metrics": risk_metrics(db), "distribution": risk_distribution(db)}
