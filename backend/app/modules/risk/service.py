"""Central deterministic risk engine.

Combines independent rule hits with configurable weights using a probabilistic
OR: combined = 100 * (1 - product(1 - score_i / 100)).
This keeps one strong rule near its score and makes multiple weak signals add
up with diminishing returns. Every decision lists its input factors.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.base import RuleHit
from app.detection.rules import RULES
from app.events.constants import SEVERITIES, SEVERITY_RANK
from app.models import RiskAssessment, RuleWeight, SecurityEvent


def level_for(score: float) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def seed_rule_weights(db: Session) -> None:
    existing = {row.rule_id for row in db.scalars(select(RuleWeight)).all()}
    for rule in RULES:
        if rule.id not in existing:
            db.add(RuleWeight(rule_id=rule.id, title=rule.title, weight=1.0, enabled=True))
    db.commit()


def load_weights(db: Session, rule_ids: list[str]) -> dict[str, RuleWeight]:
    if not rule_ids:
        return {}
    rows = db.scalars(select(RuleWeight).where(RuleWeight.rule_id.in_(rule_ids))).all()
    return {row.rule_id: row for row in rows}


def combine_hits(
    hits: list[RuleHit], weights: dict[str, RuleWeight] | None = None
) -> dict[str, Any]:
    weights = weights or {}
    factors: list[dict[str, Any]] = []
    remaining = 1.0
    weighted_score_total = 0.0
    weighted_conf_total = 0.0
    for hit in hits:
        config = weights.get(hit.rule_id)
        weight = config.weight if config is not None else 1.0
        enabled = config.enabled if config is not None else True
        if not enabled or weight <= 0:
            continue
        score = max(0.0, min(100.0, hit.score * weight))
        confidence = max(0.0, min(1.0, hit.confidence))
        remaining *= 1.0 - score / 100.0
        weighted_score_total += score
        weighted_conf_total += score * confidence
        factors.append(
            {
                "rule_id": hit.rule_id,
                "title": hit.title,
                "description": hit.description,
                "base_score": round(hit.score, 1),
                "weight": weight,
                "score": round(score, 1),
                "confidence": round(confidence, 2),
                "factors": hit.factors,
            }
        )
    combined = round(100.0 * (1.0 - remaining), 1) if factors else 0.0
    confidence = round(weighted_conf_total / weighted_score_total, 3) if weighted_score_total else 0.0
    top_rule = max(factors, key=lambda item: item["score"])["rule_id"] if factors else None
    return {
        "score": combined,
        "level": level_for(combined),
        "confidence": confidence,
        "rule_id": top_rule,
        "factors": factors,
    }


def assess_event(db: Session, event: SecurityEvent, hits: list[RuleHit]) -> RiskAssessment:
    weights = load_weights(db, [hit.rule_id for hit in hits])
    combined = combine_hits(hits, weights)
    assessment = RiskAssessment(
        event_id=event.id,
        score=combined["score"],
        level=combined["level"],
        confidence=combined["confidence"],
        factors=combined["factors"],
        rule_ids=[item["rule_id"] for item in combined["factors"]],
    )
    db.add(assessment)
    event.risk_score = combined["score"]
    event.confidence = combined["confidence"]
    event.rule_id = combined["rule_id"]
    event.detection_factors = combined["factors"]
    if combined["factors"]:
        current_rank = SEVERITY_RANK.get(event.severity, 0)
        new_rank = SEVERITY_RANK.get(combined["level"], 0)
        if new_rank > current_rank:
            event.severity = SEVERITIES[new_rank]
    db.flush()
    return assessment


def risk_metrics(db: Session) -> dict[str, Any]:
    assessments = db.scalars(select(RiskAssessment)).all()
    labeled = [item for item in assessments if item.is_false_positive is not None]
    false_positives = sum(1 for item in labeled if item.is_false_positive)
    flagged = [item for item in assessments if item.score >= 25]
    true_positives = sum(
        1 for item in labeled if item.score >= 25 and item.is_false_positive is False
    )
    precision = (
        round(sum(1 for item in labeled if item.score >= 25 and not item.is_false_positive) / len(labeled), 3)
        if labeled
        else None
    )
    return {
        "total_assessments": len(assessments),
        "flagged_assessments": len(flagged),
        "labeled_assessments": len(labeled),
        "false_positives_reported": false_positives,
        "false_positive_rate": round(false_positives / len(labeled), 3) if labeled else None,
        "measured_precision": precision,
        "note": "Metrics use analyst feedback labels only. Unlabeled events are excluded.",
        "true_positives_labeled": true_positives,
    }
