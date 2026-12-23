"""Outbound SIEM export route: CEF or JSON Lines, opt-in syslog forwarding."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_auditor
from app.core.database import get_db
from app.core.utils import iso_z, utcnow
from app.core.client_ip import get_client_ip
from app.events.constants import MODULES
from app.models import SecurityEvent, User
from app.modules.audit.service import record_audit
from app.services.export import (
    event_to_cef,
    event_to_jsonl,
    forward_cef_lines,
    syslog_configured,
)

router = APIRouter(prefix="/export", tags=["export"])


@router.get("/events")
def export_events(
    request: Request,
    format: str = Query(default="jsonl", pattern="^(cef|jsonl)$"),
    limit: int = Query(default=100, ge=1, le=1000),
    module: str | None = Query(default=None),
    min_risk: float | None = Query(default=None, ge=0, le=100),
    forward: bool = Query(default=False),
    user: User = Depends(require_auditor),
    db: Session = Depends(get_db),
) -> Response:
    filters = []
    if module:
        if module not in MODULES:
            raise HTTPException(status_code=422, detail="Unknown module.")
        filters.append(SecurityEvent.source_module == module)
    if min_risk is not None:
        filters.append(SecurityEvent.risk_score >= min_risk)

    rows = list(
        db.scalars(
            select(SecurityEvent)
            .where(*filters)
            .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.received_at.desc())
            .limit(limit)
        ).all()
    )

    syslog_result: dict[str, Any] = {"configured": syslog_configured(), "sent": 0}
    if forward:
        if format != "cef":
            raise HTTPException(
                status_code=400, detail="Syslog forwarding supports the cef format only."
            )
        if not syslog_configured():
            raise HTTPException(
                status_code=409,
                detail="Syslog forwarding is not configured. Set SYSLOG_HOST and SYSLOG_PORT.",
            )

    if format == "cef":
        lines = [event_to_cef(row) for row in rows]
        content = "\n".join(lines) + ("\n" if lines else "")
        media_type = "text/plain; charset=utf-8"
        extension = "cef"
        if forward:
            syslog_result = forward_cef_lines(lines)
    else:
        lines = [event_to_jsonl(row) for row in rows]
        content = "\n".join(lines) + ("\n" if lines else "")
        media_type = "application/x-ndjson"
        extension = "jsonl"

    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="export.events",
        resource_type="security_event",
        resource_id=format,
        details={
            "format": format,
            "rows": len(rows),
            "limit": limit,
            "module": module,
            "min_risk": min_risk,
            "forward": forward,
            "syslog": syslog_result,
        },
        ip_address=get_client_ip(request),
    )
    db.commit()
    stamp = iso_z(utcnow()) or ""
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": (
                f'attachment; filename="default-bank-events-{stamp[:10]}.{extension}"'
            ),
            "X-Export-Rows": str(len(rows)),
            "X-Syslog-Forwarded": str(syslog_result.get("sent", 0)),
        },
    )
