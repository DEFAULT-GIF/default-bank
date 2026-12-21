"""RECOVERY module: backup health, restore tests and system health."""
from __future__ import annotations

import hashlib
import shutil
import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.config import BACKEND_DIR, get_settings
from app.core.database import get_engine
from app.core.utils import iso_z, utcnow
from app.events.pipeline import ingest_event
from app.models import BackupRecord, DrTestRecord
from app.schemas.schemas import BackupCreate, DrTestCreate, EventIn

APP_VERSION = "1.0.0"


def _sqlite_path() -> Path | None:
    url = get_settings().database_url
    if not url.startswith("sqlite:///"):
        return None
    return Path(url[len("sqlite:///"):])


def _backup_dir() -> Path:
    path = Path(get_settings().backup_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 256), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_backup(db: Session, payload: BackupCreate, actor: str) -> BackupRecord:
    source = _sqlite_path()
    if source is None:
        record = BackupRecord(
            label=payload.label,
            status="failed",
            notes=(
                "Automatic backup supports only the SQLite development database. "
                "Use pg_dump for PostgreSQL deployments."
            ),
            created_by=actor,
            started_at=utcnow(),
            completed_at=utcnow(),
        )
        db.add(record)
        db.commit()
        return record

    target_dir = _backup_dir()
    filename = f"default_bank_{utcnow().strftime('%Y%m%dT%H%M%S%f')}.db"
    target = target_dir / filename
    try:
        src = sqlite3.connect(str(source))
        dst = sqlite3.connect(str(target))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        record = BackupRecord(
            label=payload.label,
            filename=filename,
            status="completed",
            size_bytes=target.stat().st_size,
            sha256=_sha256_file(target),
            notes=payload.notes,
            created_by=actor,
            started_at=utcnow(),
            completed_at=utcnow(),
        )
    except (sqlite3.Error, OSError) as exc:
        record = BackupRecord(
            label=payload.label,
            filename=filename,
            status="failed",
            notes=f"Backup failed: {exc}",
            created_by=actor,
            started_at=utcnow(),
            completed_at=utcnow(),
        )
    db.add(record)
    db.commit()
    return record


def restore_test(db: Session, backup_id: str, actor: str) -> BackupRecord | None:
    record = db.get(BackupRecord, backup_id)
    if record is None:
        return None
    path = _backup_dir() / record.filename
    ok = False
    detail = ""
    if record.status != "completed" or not record.filename:
        detail = "Backup did not complete, so a restore test is not possible."
    elif not path.is_file():
        detail = "Backup file is missing from the backup directory."
    elif _sha256_file(path) != record.sha256:
        detail = "Backup checksum does not match the recorded checksum."
    else:
        try:
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                result = conn.execute("PRAGMA integrity_check").fetchone()
                tables = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
                ).fetchone()
            finally:
                conn.close()
            ok = bool(result and result[0] == "ok" and tables)
            detail = (
                "Restore test passed: checksum matches and SQLite integrity_check is ok."
                if ok
                else "Restore test failed: backup database did not pass integrity checks."
            )
        except sqlite3.Error as exc:
            detail = f"Restore test failed: {exc}"
    record.restore_tested_at = utcnow()
    record.restore_result = detail[:255]
    db.flush()
    ingest_event(
        db,
        EventIn(
            source_module="recovery",
            category="health_check",
            severity="low" if ok else "high",
            entity_id=f"backup:{record.id[:8]}",
            title="Backup restore test " + ("passed" if ok else "failed"),
            description=detail,
            metadata={"backup_id": record.id, "label": record.label, "ok": ok},
            is_synthetic=True,
        ),
        actor=actor,
        allow_correlation=False,
    )
    db.commit()
    return record


def add_dr_test(db: Session, payload: DrTestCreate, actor: str) -> DrTestRecord:
    record = DrTestRecord(
        test_name=payload.test_name,
        result=payload.result,
        rto_minutes=payload.rto_minutes,
        notes=payload.notes,
        performed_by=actor,
    )
    db.add(record)
    db.commit()
    return record


def system_health(db: Session) -> dict[str, Any]:
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:  # pragma: no cover - only on a broken database
        db_ok = False
    try:
        usage = shutil.disk_usage(_backup_dir() if Path(get_settings().backup_dir).exists() else BACKEND_DIR)
        disk_free_mb = round(usage.free / (1024 * 1024), 1)
    except OSError:
        disk_free_mb = None
    return {
        "status": "ok" if db_ok else "degraded",
        "app": "DEFAULT BANK",
        "version": APP_VERSION,
        "environment": get_settings().environment,
        "database": get_engine().dialect.name,
        "database_reachable": db_ok,
        "disk_free_mb": disk_free_mb,
        "time": iso_z(utcnow()),
    }


def recovery_status(db: Session) -> dict[str, Any]:
    backups = list(db.scalars(select(BackupRecord).order_by(BackupRecord.started_at.desc()).limit(50)).all())
    completed = [item for item in backups if item.status == "completed"]
    tested = [item for item in completed if item.restore_tested_at is not None and item.restore_result.startswith("Restore test passed")]
    last_backup = completed[0] if completed else None
    last_test = tested[0] if tested else None
    dr_tests = list(db.scalars(select(DrTestRecord).order_by(DrTestRecord.performed_at.desc()).limit(50)).all())
    backup_age_hours = None
    if last_backup is not None:
        backup_age_hours = round((utcnow() - last_backup.started_at).total_seconds() / 3600, 2)
    backup_health = "healthy"
    if last_backup is None:
        backup_health = "no_backups"
    elif backup_age_hours is not None and backup_age_hours > 24:
        backup_health = "stale"
    elif last_backup is None or not any(item.restore_tested_at for item in completed):
        backup_health = "untested"
    return {
        "health": system_health(db),
        "backup_health": backup_health,
        "last_backup": {
            "id": last_backup.id,
            "label": last_backup.label,
            "started_at": iso_z(last_backup.started_at),
            "age_hours": backup_age_hours,
            "size_bytes": last_backup.size_bytes,
        }
        if last_backup
        else None,
        "last_restore_test": {
            "backup_id": last_test.id,
            "label": last_test.label,
            "tested_at": iso_z(last_test.restore_tested_at),
            "result": last_test.restore_result,
        }
        if last_test
        else None,
        "backups_total": len(backups),
        "backups_completed": len(completed),
        "dr_tests_total": len(dr_tests),
        "dr_tests_passed": sum(1 for item in dr_tests if item.result == "passed"),
        "rpo_target_hours": 24,
        "rto_target_hours": 4,
    }
