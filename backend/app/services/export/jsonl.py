"""JSON Lines encoding for security events."""
from __future__ import annotations

import json
from typing import Any

from app.core.utils import iso_z
from app.models import SecurityEvent


def event_to_record(event: SecurityEvent) -> dict[str, Any]:
    return {
        "timestamp": iso_z(event.timestamp),
        "received_at": iso_z(event.received_at),
        "event_id": event.id,
        "module": event.source_module,
        "category": event.category,
        "severity": event.severity,
        "rule_id": event.rule_id,
        "title": event.title,
        "description": event.description,
        "entity_id": event.entity_id,
        "risk_score": event.risk_score,
        "confidence": event.confidence,
        "investigation_status": event.investigation_status,
        "is_synthetic": event.is_synthetic,
        "metadata": event.metadata_ or {},
    }


def event_to_jsonl(event: SecurityEvent) -> str:
    """Convert one stored event to a single JSON line."""
    return json.dumps(event_to_record(event), sort_keys=True, separators=(",", ":"), default=str)
