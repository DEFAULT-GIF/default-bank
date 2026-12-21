"""IDENTITY module: devices, sessions and login monitoring."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.utils import utcnow
from app.events.pipeline import ingest_event
from app.models import Device, SessionRecord, User
from app.schemas.schemas import DeviceCreate, EventIn


def register_device(db: Session, payload: DeviceCreate, actor: str) -> tuple[Device, Any]:
    existing = db.scalars(select(Device).where(Device.device_id == payload.device_id)).first()
    if existing is None:
        device = Device(
            device_id=payload.device_id,
            entity_id=payload.entity_id,
            hostname=payload.hostname,
            os_name=payload.os_name,
            trusted=payload.trusted,
            notes=payload.notes,
        )
        db.add(device)
        db.flush()
        known = False
    else:
        device = existing
        device.last_seen_at = utcnow()
        device.hostname = payload.hostname or device.hostname
        device.os_name = payload.os_name or device.os_name
        device.trusted = payload.trusted
        known = True
        db.flush()
    result = ingest_event(
        db,
        EventIn(
            source_module="identity",
            category="device_registration",
            severity="low",
            entity_id=payload.entity_id,
            title=f"Device registered: {payload.device_id}",
            metadata={
                "device_id": payload.device_id,
                "hostname": payload.hostname,
                "os": payload.os_name,
                "known_device": known,
                "trusted": payload.trusted,
            },
            is_synthetic=True,
        ),
        actor=actor,
    )
    db.commit()
    return device, result


def list_devices(db: Session, entity_id: str | None = None) -> list[Device]:
    stmt = select(Device).order_by(Device.registered_at.desc())
    if entity_id:
        stmt = stmt.where(Device.entity_id == entity_id)
    return list(db.scalars(stmt).all())


def active_sessions(db: Session, user_id: str | None = None) -> list[SessionRecord]:
    stmt = select(SessionRecord).where(SessionRecord.revoked_at.is_(None)).order_by(SessionRecord.created_at.desc())
    if user_id:
        stmt = stmt.where(SessionRecord.user_id == user_id)
    return list(db.scalars(stmt).all())


def revoke_session(db: Session, session_id: str, actor: str) -> SessionRecord | None:
    session = db.get(SessionRecord, session_id)
    if session is None or session.revoked_at is not None:
        return session
    session.revoked_at = utcnow()
    owner = db.get(User, session.user_id)
    if owner is not None:
        owner.token_version += 1
    db.flush()
    return session
