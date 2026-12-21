"""Tamper-evident audit trail with a SHA-256 hash chain."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.utils import iso_z, utcnow
from app.models import AuditLog

GENESIS_HASH = "0" * 64


def _entry_hash(
    prev_hash: str,
    timestamp: datetime,
    actor: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict[str, Any],
    ip_address: str,
) -> str:
    payload = {
        "prev_hash": prev_hash,
        "timestamp": iso_z(timestamp),
        "actor": actor,
        "actor_role": actor_role,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": details or {},
        "ip_address": ip_address,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit(
    db: Session,
    *,
    actor: str,
    action: str,
    actor_role: str = "",
    resource_type: str = "",
    resource_id: str = "",
    details: dict[str, Any] | None = None,
    ip_address: str = "",
) -> AuditLog:
    last = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).first()
    prev_hash = last.entry_hash if last is not None else GENESIS_HASH
    timestamp = utcnow()
    details = details or {}
    entry = AuditLog(
        timestamp=timestamp,
        actor=actor,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
        ip_address=ip_address,
        prev_hash=prev_hash,
        entry_hash=_entry_hash(
            prev_hash, timestamp, actor, actor_role, action, resource_type, resource_id, details, ip_address
        ),
    )
    db.add(entry)
    db.flush()
    return entry


def verify_chain(db: Session) -> dict[str, Any]:
    rows = list(db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all())
    prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != prev:
            return {"valid": False, "entries": len(rows), "broken_at": row.id, "reason": "previous hash does not match"}
        expected = _entry_hash(
            row.prev_hash, row.timestamp, row.actor, row.actor_role, row.action,
            row.resource_type, row.resource_id, row.details or {}, row.ip_address,
        )
        if expected != row.entry_hash:
            return {"valid": False, "entries": len(rows), "broken_at": row.id, "reason": "entry hash does not match content"}
        prev = row.entry_hash
    return {"valid": True, "entries": len(rows), "broken_at": None, "reason": ""}
