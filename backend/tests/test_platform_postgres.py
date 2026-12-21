"""PostgreSQL verification test.

This test runs only when TEST_POSTGRES_URL is set to a PostgreSQL database that
may be migrated and written to (for example a CI service container). Without
the variable the test is skipped, so the SQLite suite stays self-contained.
"""
from __future__ import annotations

import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
PG_URL = os.environ.get("TEST_POSTGRES_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not PG_URL,
    reason="TEST_POSTGRES_URL is not set; PostgreSQL path has not been verified.",
)


def test_alembic_upgrade_and_event_roundtrip_on_postgres():
    from sqlalchemy import create_engine, select, text
    from sqlalchemy.orm import Session

    env = os.environ.copy()
    env["DATABASE_URL"] = PG_URL
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(BACKEND_DIR),
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr

    from app.models import SecurityEvent

    engine = create_engine(PG_URL, pool_pre_ping=True)
    marker = f"pg-check-{uuid.uuid4().hex[:12]}"
    try:
        with Session(engine) as session:
            version = session.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            assert version
            event = SecurityEvent(
                source_module="identity",
                category="login_failure",
                severity="low",
                entity_id=marker,
                title="PostgreSQL round-trip check",
                description="Written by test_platform_postgres.py.",
                metadata_={"check": "postgres"},
                is_synthetic=True,
            )
            session.add(event)
            session.commit()
            loaded = list(
                session.scalars(
                    select(SecurityEvent).where(SecurityEvent.entity_id == marker)
                ).all()
            )
            assert len(loaded) == 1
            assert loaded[0].metadata_ == {"check": "postgres"}
            session.delete(loaded[0])
            session.commit()
            remaining = session.scalars(
                select(SecurityEvent).where(SecurityEvent.entity_id == marker)
            ).all()
            assert remaining == []
    finally:
        engine.dispose()
