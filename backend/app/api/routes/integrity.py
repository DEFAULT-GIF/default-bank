"""INTEGRITY module routes: baselines, file checks and dependency reports."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst, require_any
from app.core.database import get_db
from app.models import User
from app.modules.audit.service import record_audit
from app.modules.integrity.service import (
    build_baseline,
    check_integrity,
    dependency_report,
    summary,
)
from app.schemas.schemas import IntegrityCheckRequest

router = APIRouter(prefix="/integrity", tags=["integrity"])


@router.get("/status")
def integrity_status(user: User = Depends(require_any), db: Session = Depends(get_db)) -> dict[str, Any]:
    return summary(db)


@router.post("/baselines")
def create_baselines(
    payload: IntegrityCheckRequest,
    request: Request,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        records = build_baseline(db, user.email, payload.paths)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="integrity.baseline_updated",
        resource_type="baseline",
        resource_id=",".join(item.path for item in records)[:200],
        details={"paths": [item.path for item in records]},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return {
        "items": [
            {"path": item.path, "sha256": item.sha256, "size_bytes": item.size_bytes} for item in records
        ]
    }


@router.post("/check")
def run_check(
    payload: IntegrityCheckRequest,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        result = check_integrity(db, user.email, payload.paths)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="integrity.check_run",
        resource_type="baseline",
        resource_id="watched-files",
        details={"checked": result["checked"], "changed": result["changed"]},
        ip_address=request.client.host if request.client else "unknown",
    )
    db.commit()
    return result


@router.get("/dependency-report")
def get_dependency_report(user: User = Depends(require_any)) -> dict[str, Any]:
    return dependency_report()
