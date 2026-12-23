"""AUDIT module routes: search, verification and export of the audit trail."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import require_auditor
from app.api.serializers import audit_out
from app.core.database import get_db
from app.core.utils import iso_z, to_naive_utc
from app.core.client_ip import get_client_ip
from app.models import AuditLog, User
from app.modules.audit.service import GENESIS_HASH, record_audit, verify_chain

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
def list_audit(
    actor: str | None = None,
    action: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    start: datetime | None = None,
    end: datetime | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(require_auditor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = []
    if actor:
        filters.append(func.lower(AuditLog.actor).like(f"%{actor.lower()}%"))
    if action:
        filters.append(AuditLog.action == action)
    if q:
        pattern = f"%{q.lower()}%"
        filters.append(
            or_(
                func.lower(AuditLog.action).like(pattern),
                func.lower(AuditLog.actor).like(pattern),
                func.lower(AuditLog.resource_id).like(pattern),
                func.lower(AuditLog.resource_type).like(pattern),
            )
        )
    if start:
        filters.append(AuditLog.timestamp >= to_naive_utc(start))
    if end:
        filters.append(AuditLog.timestamp <= to_naive_utc(end))
    total = int(db.scalar(select(func.count()).select_from(AuditLog).where(*filters)) or 0)
    rows = db.scalars(
        select(AuditLog)
        .where(*filters)
        .order_by(AuditLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return {
        "items": [audit_out(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, (total + page_size - 1) // page_size),
    }


@router.get("/verify")
def verify(user: User = Depends(require_auditor), db: Session = Depends(get_db)) -> dict[str, Any]:
    result = verify_chain(db)
    head = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).first()
    return {
        **result,
        "genesis_hash": GENESIS_HASH,
        "head_hash": head.entry_hash if head else GENESIS_HASH,
        "verified_at": iso_z(func_now()),
    }


def func_now():
    from app.core.utils import utcnow

    return utcnow()


@router.get("/export")
def export_audit(
    request: Request,
    format: str = Query(default="json", pattern="^(json|csv)$"),
    limit: int = Query(default=5000, ge=1, le=10000),
    user: User = Depends(require_auditor),
    db: Session = Depends(get_db),
) -> Response:
    rows = list(db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).all())
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="audit.exported",
        resource_type="audit_log",
        resource_id=format,
        details={"rows": len(rows), "format": format},
        ip_address=get_client_ip(request),
    )
    db.commit()
    stamp = iso_z(func_now()) or ""
    if format == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            ["id", "timestamp", "actor", "actor_role", "action", "resource_type", "resource_id", "ip_address", "details", "prev_hash", "entry_hash"]
        )
        for row in reversed(rows):
            writer.writerow(
                [
                    row.id,
                    iso_z(row.timestamp),
                    row.actor,
                    row.actor_role,
                    row.action,
                    row.resource_type,
                    row.resource_id,
                    row.ip_address,
                    json.dumps(row.details or {}, sort_keys=True, default=str),
                    row.prev_hash,
                    row.entry_hash,
                ]
            )
        return Response(
            content=buffer.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="default-bank-audit-{stamp[:10]}.csv"'},
        )
    payload = {
        "exported_at": stamp,
        "exported_by": user.email,
        "rows": [audit_out(row) for row in reversed(rows)],
    }
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="default-bank-audit-{stamp[:10]}.json"'},
    )
