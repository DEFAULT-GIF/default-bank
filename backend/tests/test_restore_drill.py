"""Unit and integration tests for scripts/restore_drill.py."""
from __future__ import annotations

import importlib.util
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

REPO_DIR = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_DIR / "scripts" / "restore_drill.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("restore_drill", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_normalize_and_mask_postgres_url():
    mod = _load_script()
    assert (
        mod.normalize_postgres_url("postgresql+psycopg://u:s3cr3t@db.internal:5432/default_bank")
        == "postgresql://u:s3cr3t@db.internal:5432/default_bank"
    )
    assert (
        mod.normalize_postgres_url("postgres://u:p@localhost/db")
        == "postgresql://u:p@localhost/db"
    )
    masked = mod.mask_postgres_url("postgresql://admin:SuperSecret!@db.internal:5432/default_bank")
    assert "SuperSecret!" not in masked
    assert "admin:***@db.internal:5432/default_bank" in masked
    with pytest.raises(ValueError):
        mod.normalize_postgres_url("sqlite:///./test.db")


def test_sqlite_restore_drill_passes(tmp_path):
    mod = _load_script()
    db_file = tmp_path / "sample.db"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute("CREATE TABLE users (id TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE audit_logs (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE organization_apps (id TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE alembic_version (version_num TEXT)")
        conn.execute("INSERT INTO users VALUES ('u1')")
        conn.execute("INSERT INTO alembic_version VALUES ('f7a1b3c5d6e8')")
        conn.commit()
    finally:
        conn.close()

    report = mod.run_drill(db_file)
    assert report["ok"] is True
    assert report["backend"] == "sqlite"
    assert report["integrity_check"] == "ok"
    assert report["missing_tables"] == []
    assert report["row_counts"]["users"] == 1
    assert len(report["backup_sha256"]) == 64


@pytest.mark.skipif(
    not os.environ.get("TEST_POSTGRES_URL") or shutil.which("pg_dump") is None,
    reason="TEST_POSTGRES_URL or pg_dump is not available.",
)
def test_postgres_restore_drill_real_dump_and_restore():
    mod = _load_script()
    report = mod.run_postgres_drill(os.environ["TEST_POSTGRES_URL"])
    assert report["ok"] is True, report
    assert report["backend"] == "postgresql"
    assert report["dump_size_bytes"] > 0
    assert len(report["dump_sha256"]) == 64
    assert report["counts_match"] is True
    assert report["alembic_version_match"] is True
    assert report["missing_tables"] == []
