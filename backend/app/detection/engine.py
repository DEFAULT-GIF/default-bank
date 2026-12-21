"""Detection engine: runs rule evaluators for one stored event."""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.core.utils import utcnow
from app.detection.base import RuleContext, RuleHit
from app.detection.rules import RULES
from app.models import SecurityEvent


def evaluate_rules(event: SecurityEvent, db: Session) -> list[RuleHit]:
    ctx = RuleContext(db=db, now=utcnow())
    hits: list[RuleHit] = []
    for rule in RULES:
        if rule.module != event.source_module:
            continue
        if rule.categories is not None and event.category not in rule.categories:
            continue
        hit = rule.evaluator(event, ctx)
        if hit is not None:
            hits.append(hit)
    return hits
