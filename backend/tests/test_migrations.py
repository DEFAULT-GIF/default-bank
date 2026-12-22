"""Database migration test: a fresh database reaches the full schema."""
from __future__ import annotations

import sqlite3
from pathlib import Path

from alembic import command
from alembic.config import Config

BACKEND_DIR = Path(__file__).resolve().parents[1]


def test_alembic_upgrade_head_creates_schema(tmp_path, monkeypatch):
    db_path = tmp_path / "migrated.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        config = Config(str(BACKEND_DIR / "alembic.ini"))
        config.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
        command.upgrade(config, "head")
    finally:
        get_settings.cache_clear()

    connection = sqlite3.connect(str(db_path))
    try:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        app_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(organization_apps)")
        }
    finally:
        connection.close()
    expected = {
        "organizations",
        "organization_apps",
        "rate_limit_hits",
        "users",
        "sessions",
        "security_events",
        "risk_assessments",
        "rule_weights",
        "incidents",
        "incident_actions",
        "threat_indicators",
        "audit_logs",
        "integrity_baselines",
        "devices",
        "backup_records",
        "dr_test_records",
        "alembic_version",
    }
    assert expected <= tables
    assert {
        "embed_url",
        "bundle_sha256",
        "bundle_size_bytes",
        "bundle_file_count",
        "bundle_uploaded_by",
        "bundle_uploaded_at",
        "bundle_status",
        "bundle_approved_by",
        "bundle_approved_at",
        "bundle_review_note",
        "bundle_scan_summary",
        "is_demo",
    } <= app_columns
