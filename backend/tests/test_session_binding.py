"""Session binding (User-Agent SHA-256 hash) and idle timeout tests."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.core.config import get_settings, security_configuration_errors
from app.core.security import hash_user_agent
from app.core.utils import utcnow
from tests.helpers import ADMIN_EMAIL, ADMIN_PASSWORD, login


def test_cookie_session_rejected_and_revoked_when_user_agent_changes(client):
    res = client.post(
        "/api/v1/auth/login",
        headers={"User-Agent": "Mozilla/5.0 BankBrowser/1.0"},
        json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
    )
    assert res.status_code == 200, res.text

    # Same User-Agent continues to work.
    ok = client.get("/api/v1/auth/me", headers={"User-Agent": "Mozilla/5.0 BankBrowser/1.0"})
    assert ok.status_code == 200

    # Changing User-Agent rejects and revokes the cookie session.
    rejected = client.get("/api/v1/auth/me", headers={"User-Agent": "EvilScraper/9.9"})
    assert rejected.status_code == 401
    assert "binding" in rejected.json()["detail"].lower()

    # Even switching back to the original User-Agent fails because the session was revoked.
    assert client.get("/api/v1/auth/me", headers={"User-Agent": "Mozilla/5.0 BankBrowser/1.0"}).status_code == 401

    # Fresh login can inspect the audit trail entry.
    fresh = login(client)
    assert fresh.status_code == 200
    headers = {"Authorization": f"Bearer {fresh.json()['access_token']}"}
    audit = client.get("/api/v1/audit?action=auth.session_ua_mismatch", headers=headers)
    assert audit.status_code == 200
    assert audit.json()["total"] == 1
    details = audit.json()["items"][0]["details"]
    assert details["expected_ua_hash"] == hash_user_agent("Mozilla/5.0 BankBrowser/1.0")[:16]
    assert details["actual_ua_hash"] == hash_user_agent("EvilScraper/9.9")[:16]


def test_long_user_agent_changes_past_255_chars_still_detected(client):
    base = "A" * 260
    res = client.post(
        "/api/v1/auth/login",
        headers={"User-Agent": base + "-orig"},
        json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
    )
    assert res.status_code == 200
    assert client.get("/api/v1/auth/me", headers={"User-Agent": base + "-orig"}).status_code == 200
    assert client.get("/api/v1/auth/me", headers={"User-Agent": base + "-swap"}).status_code == 401


def test_session_idle_timeout_revokes_and_audits(client, monkeypatch):
    monkeypatch.setenv("SESSION_IDLE_TIMEOUT_MINUTES", "15")
    get_settings.cache_clear()
    try:
        token = login(client).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 200

        from app.core.database import get_session_factory
        from app.models import SessionRecord

        db = get_session_factory()()
        try:
            row = db.scalars(select(SessionRecord).order_by(SessionRecord.created_at.desc())).first()
            assert row is not None
            row.last_seen_at = utcnow() - timedelta(minutes=20)
            db.commit()
        finally:
            db.close()

        timed_out = client.get("/api/v1/auth/me", headers=headers)
        assert timed_out.status_code == 401
        assert "inactivity" in timed_out.json()["detail"].lower()

        fresh = login(client)
        fresh_headers = {"Authorization": f"Bearer {fresh.json()['access_token']}"}
        audit = client.get("/api/v1/audit?action=auth.session_idle_timeout", headers=fresh_headers)
        assert audit.status_code == 200
        assert audit.json()["total"] == 1
    finally:
        get_settings.cache_clear()


def test_production_validates_idle_timeout(monkeypatch):
    monkeypatch.setenv("DB_ENV", "production")
    monkeypatch.setenv("JWT_SECRET", "a" * 48)
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "StrongProdPassword!123")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@localhost:5432/default_bank")
    monkeypatch.setenv("SESSION_IDLE_TIMEOUT_MINUTES", "0")
    get_settings.cache_clear()
    try:
        errors = security_configuration_errors(get_settings())
        assert any("SESSION_IDLE_TIMEOUT_MINUTES" in err for err in errors)
    finally:
        get_settings.cache_clear()
