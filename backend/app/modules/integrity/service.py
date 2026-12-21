"""INTEGRITY module: configuration and file integrity monitoring."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import BACKEND_DIR, get_settings
from app.models import IntegrityBaseline, SecurityEvent
from app.events.pipeline import ingest_event
from app.schemas.schemas import EventIn

DEFAULT_WATCH_FILES = (
    "app/main.py",
    "app/core/config.py",
    "app/core/security.py",
    "requirements.txt",
)
DEPENDENCY_REPORT = BACKEND_DIR / "reports" / "dependency-audit.json"


def _watch_root() -> Path:
    return Path(get_settings().watch_root).resolve()


def _safe_path(relative: str) -> Path:
    root = _watch_root()
    candidate = (root / relative).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError(f"Path '{relative}' is outside the watched directory.")
    return candidate


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 256), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _default_targets() -> list[str]:
    root = _watch_root()
    return [rel for rel in DEFAULT_WATCH_FILES if (root / rel).is_file()]


def build_baseline(db: Session, actor: str, paths: list[str] | None = None) -> list[IntegrityBaseline]:
    targets = paths or _default_targets()
    if not targets:
        targets = ["requirements.txt"]
    records: list[IntegrityBaseline] = []
    for relative in targets:
        file_path = _safe_path(relative)
        if not file_path.is_file():
            raise ValueError(f"File not found in watched directory: {relative}")
        sha = _sha256_file(file_path)
        existing = db.scalars(select(IntegrityBaseline).where(IntegrityBaseline.path == relative)).first()
        if existing is None:
            existing = IntegrityBaseline(
                path=relative, sha256=sha, size_bytes=file_path.stat().st_size, updated_by=actor
            )
            db.add(existing)
        else:
            existing.sha256 = sha
            existing.size_bytes = file_path.stat().st_size
            existing.updated_by = actor
        records.append(existing)
    db.commit()
    return records


def check_integrity(db: Session, actor: str, paths: list[str] | None = None) -> dict[str, Any]:
    if paths:
        for relative in paths:
            if db.scalars(select(IntegrityBaseline).where(IntegrityBaseline.path == relative)).first() is None:
                build_baseline(db, actor, [relative])
        baselines = list(
            db.scalars(select(IntegrityBaseline).where(IntegrityBaseline.path.in_(paths))).all()
        )
    else:
        baselines = list(db.scalars(select(IntegrityBaseline).order_by(IntegrityBaseline.path)).all())
    findings: list[dict[str, Any]] = []
    for baseline in baselines:
        file_path = _safe_path(baseline.path)
        if not file_path.is_file():
            findings.append({"path": baseline.path, "status": "missing", "expected": baseline.sha256, "actual": None})
            ingest_event(
                db,
                EventIn(
                    source_module="integrity",
                    category="file_change",
                    severity="medium",
                    entity_id=f"file:{baseline.path}",
                    title=f"Watched file missing: {baseline.path}",
                    metadata={
                        "path": baseline.path,
                        "expected_sha256": baseline.sha256,
                        "actual_sha256": None,
                        "changed": True,
                        "missing": True,
                    },
                    is_synthetic=True,
                ),
                actor=actor,
                allow_correlation=False,
            )
            continue
        actual = _sha256_file(file_path)
        if actual != baseline.sha256:
            findings.append({"path": baseline.path, "status": "modified", "expected": baseline.sha256, "actual": actual})
            ingest_event(
                db,
                EventIn(
                    source_module="integrity",
                    category="file_change",
                    severity="medium",
                    entity_id=f"file:{baseline.path}",
                    title=f"File integrity mismatch: {baseline.path}",
                    metadata={
                        "path": baseline.path,
                        "expected_sha256": baseline.sha256,
                        "actual_sha256": actual,
                        "changed": True,
                    },
                    is_synthetic=True,
                ),
                actor=actor,
                allow_correlation=False,
            )
        else:
            findings.append({"path": baseline.path, "status": "ok", "expected": baseline.sha256, "actual": actual})
    return {
        "checked": len(baselines),
        "changed": sum(1 for item in findings if item["status"] != "ok"),
        "findings": findings,
    }


def dependency_report() -> dict[str, Any]:
    """Return the last local dependency audit if it exists. Never invents results."""
    if not DEPENDENCY_REPORT.is_file():
        return {
            "available": False,
            "note": "No dependency audit report found. Run scripts/dependency_audit.sh to create one.",
            "vulnerabilities": [],
        }
    try:
        data = json.loads(DEPENDENCY_REPORT.read_text(encoding="utf-8"))
        return {"available": True, "source": str(DEPENDENCY_REPORT.name), **data}
    except (OSError, json.JSONDecodeError) as exc:
        return {"available": False, "note": f"Report could not be read: {exc}", "vulnerabilities": []}


def summary(db: Session) -> dict[str, Any]:
    baselines = list(db.scalars(select(IntegrityBaseline).order_by(IntegrityBaseline.path)).all())
    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.source_module == "integrity")
            .order_by(SecurityEvent.timestamp.desc())
            .limit(50)
        ).all()
    )
    return {
        "baseline_count": len(baselines),
        "baselines": [
            {"path": item.path, "sha256": item.sha256, "size_bytes": item.size_bytes, "updated_at": item.updated_at}
            for item in baselines
        ],
        "open_findings": sum(
            1 for item in events if item.category in ("file_change", "config_change") and item.risk_score >= 25
        ),
        "dependency_report": dependency_report(),
    }
