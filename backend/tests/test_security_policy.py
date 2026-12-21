"""MFA-required policy for privileged roles and the shared rate-limit store."""
from __future__ import annotations

import time

from tests.helpers import ADMIN_PASSWORD, login


def test_mfa_required_policy_for_privileged_roles(app_env, monkeypatch):
    monkeypatch.setenv("MFA_REQUIRED_ROLES", "admin,analyst")
    from fastapi.testclient import TestClient

    from app.core.config import get_settings
    from app.core.security import totp_code
    from app.main import create_app

    get_settings.cache_clear()
    with TestClient(create_app()) as client:
        first = login(client)
        assert first.status_code == 200, first.text
        body = first.json()
        assert body["mfa_required"] is True
        assert body["mfa_enrollment_required"] is True
        limited = {"Authorization": f"Bearer {body['access_token']}"}

        me = client.get("/api/v1/auth/me", headers=limited)
        assert me.status_code == 200
        assert me.json()["mfa_enrollment_required"] is True

        blocked = client.get("/api/v1/events", headers=limited)
        assert blocked.status_code == 403
        assert "MFA" in blocked.json()["detail"]
        assert client.get("/api/v1/dashboard/overview", headers=limited).status_code == 403
        assert client.get("/api/v1/users", headers=limited).status_code == 403
        assert (
            client.post(
                "/api/v1/phishing/analyze-url",
                headers=limited,
                json={"url": "https://example.test"},
            ).status_code
            == 403
        )

        setup = client.post("/api/v1/auth/mfa/setup", headers=limited)
        assert setup.status_code == 200, setup.text
        secret = setup.json()["secret"]
        code = totp_code(secret, int(time.time() // 30))
        enabled = client.post("/api/v1/auth/mfa/enable", headers=limited, json={"code": code})
        assert enabled.status_code == 200, enabled.text
        payload = enabled.json()
        assert payload["mfa_enabled"] is True
        assert payload.get("access_token")
        full = {"Authorization": f"Bearer {payload['access_token']}"}
        assert client.get("/api/v1/auth/me", headers=full).json()["mfa_enrollment_required"] is False
        assert client.get("/api/v1/events", headers=full).status_code == 200

        # The restricted enrolment session was revoked when it was upgraded.
        assert client.get("/api/v1/auth/me", headers=limited).status_code == 401

        # Privileged roles cannot disable MFA.
        disable = client.post(
            "/api/v1/auth/mfa/disable", headers=full, json={"password": ADMIN_PASSWORD}
        )
        assert disable.status_code == 403
        assert "required" in disable.json()["detail"].lower()

        # The next login requires the TOTP code and receives a full session.
        no_code = login(client)
        assert no_code.status_code == 401
        new_code = totp_code(secret, int(time.time() // 30))
        relogin = login(client, totp_code=new_code)
        assert relogin.status_code == 200, relogin.text
        assert relogin.json()["mfa_enrollment_required"] is False
        fresh = {"Authorization": f"Bearer {relogin.json()['access_token']}"}
        assert client.get("/api/v1/events", headers=fresh).status_code == 200


def test_database_rate_limiter_is_shared_across_instances(app_env, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_STORE", "database")
    from app.core.config import get_settings
    from app.core.database import init_db, reset_engine

    get_settings.cache_clear()
    reset_engine()
    init_db()
    from app.core.rate_limit import DatabaseSlidingWindowLimiter, limiter

    first = DatabaseSlidingWindowLimiter()
    second = DatabaseSlidingWindowLimiter()
    assert first.allow("api:shared-test", 2, 60) == (True, 0)
    assert second.allow("api:shared-test", 2, 60) == (True, 0)
    allowed, retry = first.allow("api:shared-test", 2, 60)
    assert allowed is False
    assert retry >= 1
    # Another bucket is unaffected.
    assert second.allow("api:other-test", 1, 60) == (True, 0)

    # The facade uses the configured database store.
    assert limiter.allow("api:facade-test", 1, 60)[0] is True
    assert limiter.allow("api:facade-test", 1, 60)[0] is False
    limiter.reset()
    assert limiter.allow("api:facade-test", 1, 60)[0] is True
    limiter.reset()


def test_database_rate_limiter_limits_http_requests(app_env, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_STORE", "database")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setenv("AUTH_RATE_LIMIT_PER_MINUTE", "2")
    from fastapi.testclient import TestClient

    from app.core.config import get_settings
    from app.core.database import reset_engine
    from app.core.rate_limit import limiter
    from app.main import create_app

    get_settings.cache_clear()
    reset_engine()
    limiter.reset()
    with TestClient(create_app()) as client:
        bad = {"email": "nobody@test.local", "password": "WrongPass!123"}
        assert client.post("/api/v1/auth/login", json=bad).status_code == 401
        assert client.post("/api/v1/auth/login", json=bad).status_code == 401
        limited = client.post("/api/v1/auth/login", json=bad)
        assert limited.status_code == 429
        assert "retry-after" in limited.headers


def test_database_rate_limiter_falls_back_when_store_unavailable(app_env, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_STORE", "database")
    from app.core.config import get_settings
    from app.core.database import reset_engine

    get_settings.cache_clear()
    reset_engine()
    from app.core.rate_limit import DatabaseSlidingWindowLimiter

    # The table is not created in this test, so the limiter must fail over safely.
    fallback = DatabaseSlidingWindowLimiter()
    assert fallback.allow("api:fallback-test", 1, 60) == (True, 0)
    allowed, retry = fallback.allow("api:fallback-test", 1, 60)
    assert allowed is False
    assert retry >= 1
