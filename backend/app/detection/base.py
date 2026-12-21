"""Shared types for deterministic detection rules."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from sqlalchemy.orm import Session

from app.models import SecurityEvent


@dataclass
class RuleContext:
    db: Session
    now: datetime


@dataclass
class RuleHit:
    rule_id: str
    title: str
    description: str
    score: float
    confidence: float
    factors: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class RuleDefinition:
    id: str
    module: str
    title: str
    description: str
    categories: tuple[str, ...] | None
    evaluator: Callable[[SecurityEvent, RuleContext], RuleHit | None]
