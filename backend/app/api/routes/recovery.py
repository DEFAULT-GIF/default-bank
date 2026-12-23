"""RECOVERY module routes: backups, restore tests, DR records and health."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_any
from app.api.serializers import backup_out, dr_out
from app.core.database import get_db
from app.core.client_ip import get_client_ip
from app.models import BackupRecord, DrTestRecord, User
from app.modules.audit.service import record_audit
from app.modules.recovery.service import (
    add_dr_test,
    create_backup,
    recovery_status,
    restore_test,
    system_health,
)
from app.schemas.schemas import BackupCreate, DrTestCreate

router = APIRouter(prefix="/recovery", tags=["recovery"])


def _ip(request: Request) -> str:
    return get_client_ip(request)


@router.get("/status")
def status(user: User = Depends(require_any), db: Session = Depends(get_db)) -> dict[str, Any]:
    return recovery_status(db)


@router.get("/health")
def health(user: User = Depends(require_any), db: Session = Depends(get_db)) -> dict[str, Any]:
    return system_health(db)


@router.get("/backups")
def list_backups(user: User = Depends(require_any), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.scalars(select(BackupRecord).order_by(BackupRecord.started_at.desc()).limit(100)).all()
    return {"items": [backup_out(row) for row in rows]}


@router.post("/backups", status_code=201)
def run_backup(
    payload: BackupCreate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    record = create_backup(db, payload, admin.email)
    record_audit(
        db,
        actor=admin.email,
        actor_role=admin.role,
        action="recovery.backup_created",
        resource_type="backup",
        resource_id=record.id,
        details={"status": record.status, "size_bytes": record.size_bytes, "filename": record.filename},
        ip_address=_ip(request),
    )
    db.commit()
    return backup_out(record)


@router.post("/backups/{backup_id}/restore-test")
def run_restore_test(
    backup_id: str,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    record = restore_test(db, backup_id, admin.email)
    if record is None:
        raise HTTPException(status_code=404, detail="Backup not found.")
    record_audit(
        db,
        actor=admin.email,
        actor_role=admin.role,
        action="recovery.restore_tested",
        resource_type="backup",
        resource_id=record.id,
        details={"result": record.restore_result},
        ip_address=_ip(request),
    )
    db.commit()
    return backup_out(record)


@router.get("/dr-tests")
def list_dr_tests(user: User = Depends(require_any), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.scalars(select(DrTestRecord).order_by(DrTestRecord.performed_at.desc()).limit(100)).all()
    return {"items": [dr_out(row) for row in rows]}


@router.post("/dr-tests", status_code=201)
def create_dr_test(
    payload: DrTestCreate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    record = add_dr_test(db, payload, admin.email)
    record_audit(
        db,
        actor=admin.email,
        actor_role=admin.role,
        action="recovery.dr_test_recorded",
        resource_type="dr_test",
        resource_id=record.id,
        details={"test_name": record.test_name, "result": record.result, "rto_minutes": record.rto_minutes},
        ip_address=_ip(request),
    )
    db.commit()
    return dr_out(record)
