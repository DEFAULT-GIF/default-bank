"""Offline artifact inspector route (defensive reverse engineering)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.deps import require_analyst
from app.api.serializers import assessment_out, event_out, incident_out
from app.core.database import get_db
from app.core.client_ip import get_client_ip
from app.events.pipeline import ingest_event
from app.models import User
from app.modules.audit.service import record_audit
from app.schemas.schemas import ArtifactAnalyzeRequest, EventIn
from app.services.artifact_inspector import inspect_artifact

router = APIRouter(prefix="/inspector", tags=["inspector"])


def _ip(request: Request) -> str:
    return get_client_ip(request)


@router.post("/analyze")
def analyze_artifact(
    payload: ArtifactAnalyzeRequest,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        analysis = inspect_artifact(
            filename=payload.filename,
            content=payload.content,
            content_base64=payload.content_base64,
            content_type=payload.content_type,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    raw_content_supplied = payload.content is not None or payload.content_base64 is not None
    if not raw_content_supplied:  # pragma: no cover - schema validator also enforces this
        raise HTTPException(status_code=422, detail="Provide content or content_base64.")

    filename = analysis["filename"] or analysis["file_type"]
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="inspector.analyzed",
        resource_type="artifact",
        resource_id=analysis["sha256"][:32],
        details={
            "filename": filename,
            "file_type": analysis["file_type"],
            "size_bytes": analysis["size_bytes"],
            "sha256": analysis["sha256"],
            "indicator_counts": analysis["indicator_counts"],
            "offline_only": True,
            "is_synthetic": payload.is_synthetic,
        },
        ip_address=_ip(request),
    )
    # Only derived indicators and hashes are stored. Raw submitted content is never persisted.
    metadata = {
        "filename": analysis["filename"],
        "file_type": analysis["file_type"],
        "content_type": analysis["content_type"],
        "size_bytes": analysis["size_bytes"],
        "sha256": analysis["sha256"],
        "sha1": analysis["sha1"],
        "md5": analysis["md5"],
        "verdict": analysis["verdict"],
        "indicator_counts": analysis["indicator_counts"],
        "indicators": analysis["indicators"][:25],
        "extracted": {
            "urls": analysis["extracted"]["urls"][:10],
            "domains": analysis["extracted"]["domains"][:10],
            "ips": analysis["extracted"]["ips"][:10],
        },
        "offline_only": True,
    }
    result = ingest_event(
        db,
        EventIn(
            source_module="intelligence",
            category="artifact_analysis",
            severity="medium" if analysis["indicators"] else "low",
            entity_id=f"artifact:{analysis['sha256'][:16]}",
            title=f"Artifact analysis: {filename}"[:250],
            description=analysis["summary"][:1000],
            metadata=metadata,
            is_synthetic=payload.is_synthetic,
        ),
        actor=user.email,
    )
    db.commit()
    return {
        "analysis": analysis,
        "event": event_out(result.event),
        "assessment": assessment_out(result.assessment),
        "incident": incident_out(result.incident) if result.incident else None,
    }
