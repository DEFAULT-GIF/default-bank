#!/usr/bin/env python3
"""Backup and restore drill for the SQLite database.

Takes a consistent online backup copy into the system temp directory, checks
SHA-256 and SQLite integrity, counts key tables, then removes the temp files.
Exit code 0 means the drill passed. This does not replace PostgreSQL restore
drills (see docs/operations/BACKUP_RESTORE_DRILL.md).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

KEY_TABLES = ("users", "audit_logs", "organization_apps")
REQUIRED_TABLES = ("users", "audit_logs", "alembic_version")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 256), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_drill(source: Path) -> dict:
    source = source.resolve()
    if not source.is_file():
        return {"ok": False, "error": f"Source database not found: {source}"}
    started = datetime.now(timezone.utc).isoformat()
    with tempfile.TemporaryDirectory(prefix="defaultbank-drill-") as tmp:
        dest = Path(tmp) / "restore-check.db"
        src = sqlite3.connect(f"file:{source.as_posix()}?mode=ro", uri=True)
        try:
            dst = sqlite3.connect(str(dest))
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
        backup_sha256 = sha256_file(dest)
        conn = sqlite3.connect(f"file:{dest.as_posix()}?mode=ro", uri=True)
        try:
            integrity_row = conn.execute("PRAGMA integrity_check").fetchone()
            integrity = str(integrity_row[0]) if integrity_row else "missing"
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            missing = [name for name in REQUIRED_TABLES if name not in tables]
            counts = {
                name: int(conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0])
                for name in KEY_TABLES
                if name in tables
            }
        finally:
            conn.close()
        backup_size = dest.stat().st_size
    ok = integrity == "ok" and not missing
    return {
        "ok": ok,
        "started_at": started,
        "source": str(source),
        "source_size_bytes": source.stat().st_size,
        "backup_size_bytes": backup_size,
        "backup_sha256": backup_sha256,
        "integrity_check": integrity,
        "missing_tables": missing,
        "row_counts": counts,
        "note": "Temp backup removed after the check. Store off-site backups separately.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a SQLite backup and restore drill.")
    parser.add_argument(
        "--source",
        default=str(Path(__file__).resolve().parents[1] / "backend" / "default_bank.db"),
        help="Path to the SQLite database (default: backend/default_bank.db)",
    )
    args = parser.parse_args()
    result = run_drill(Path(args.source))
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
