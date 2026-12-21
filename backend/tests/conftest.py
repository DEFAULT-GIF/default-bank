"""Pytest fixtures: isolated SQLite database and test client per test."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_DIR = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from tests.helpers import ADMIN_EMAIL, ADMIN_PASSWORD, auth_headers  # noqa: E402


@pytest.fixture()
def app_env(tmp_path, monkeypatch):
    watch = tmp_path / "watch"
    watch.mkdir()
    (watch / "config.txt").write_text("setting=original\n", encoding="utf-8")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    monkeypatch.setenv("PBKDF2_ITERATIONS", "2000")
    monkeypatch.setenv("JWT_SECRET", "unit-test-secret-key")
    monkeypatch.setenv("BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("INTEGRITY_WATCH_ROOT", str(watch))
    monkeypatch.setenv("SEED_ADMIN_EMAIL", ADMIN_EMAIL)
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", ADMIN_PASSWORD)
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "100000")
    monkeypatch.setenv("AUTH_RATE_LIMIT_PER_MINUTE", "100000")
    from app.core.config import get_settings
    from app.core.database import reset_engine
    from app.core.rate_limit import limiter

    get_settings.cache_clear()
    reset_engine()
    limiter.reset()
    yield tmp_path
    reset_engine()
    get_settings.cache_clear()
    limiter.reset()


@pytest.fixture()
def client(app_env):
    from fastapi.testclient import TestClient

    from app.main import create_app

    application = create_app()
    with TestClient(application) as test_client:
        yield test_client


@pytest.fixture()
def admin_headers(client):
    return auth_headers(client)
