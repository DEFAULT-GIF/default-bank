"""Authentication, MFA, session and RBAC tests."""
from __future__ import annotations

import time

from app.core.security import totp_code
from tests.helpers import ADMIN_EMAIL, USER_PASSWORD, auth_headers, login, make_user


def test_login_me_and_security_headers(client):
    response = login(client)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["user"]["email"] == ADMIN_EMAIL
    assert body["user"]["role"] == "admin"
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.status_code == 200
    assert me.json()["email"] == ADMIN_EMAIL
    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["x-content-type-options"] == "nosniff"
    assert "content-security-policy" in health.headers
    assert health.json()["status"] == "ok"


def test_unauthenticated_and_bad_token(client):
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/events", headers={"Authorization": "Bearer not-a-token"}).status_code == 401


def test_lockout_after_repeated_failures(client):
    for _ in range(5):
        response = login(client, password="WrongPassword!1")
        assert response.status_code == 401
    blocked = login(client)
    assert blocked.status_code == 423


def test_logout_revokes_session(client):
    token = login(client).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
    assert client.post("/api/v1/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_mfa_lifecycle(client):
    headers = auth_headers(client)
    setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    bad = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": "000000"})
    assert bad.status_code == 400
    code = totp_code(secret, int(time.time() // 30))
    enabled = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": code})
    assert enabled.status_code == 200
    assert enabled.json()["user"]["mfa_enabled"] is True

    no_code = login(client)
    assert no_code.status_code == 401
    assert "MFA" in no_code.json()["detail"]
    valid_code = totp_code(secret, int(time.time() // 30))
    ok = login(client, totp_code=valid_code)
    assert ok.status_code == 200, ok.text

    disabled = client.post("/api/v1/auth/mfa/disable", headers=headers, json={"password": "WrongPassword!1"})
    assert disabled.status_code == 401
    disabled = client.post("/api/v1/auth/mfa/disable", headers=headers, json={"password": "AdminPass!12345"})
    assert disabled.status_code == 200
    assert login(client).status_code == 200


def test_password_change_revokes_other_sessions(client):
    first = login(client)
    assert first.status_code == 200
    old_headers = {"Authorization": f"Bearer {first.json()['access_token']}"}
    second = login(client)
    keep_headers = {"Authorization": f"Bearer {second.json()['access_token']}"}

    wrong = client.post(
        "/api/v1/auth/password/change",
        headers=old_headers,
        json={"current_password": "WrongPass!123", "new_password": "FreshPass!98765"},
    )
    assert wrong.status_code == 401
    weak = client.post(
        "/api/v1/auth/password/change",
        headers=old_headers,
        json={"current_password": "AdminPass!12345", "new_password": "short"},
    )
    assert weak.status_code == 422

    changed = client.post(
        "/api/v1/auth/password/change",
        headers=old_headers,
        json={"current_password": "AdminPass!12345", "new_password": "FreshPass!98765"},
    )
    assert changed.status_code == 200, changed.text
    assert changed.json()["sessions_revoked"] >= 2
    fresh_headers = {"Authorization": f"Bearer {changed.json()['access_token']}"}
    assert client.get("/api/v1/auth/me", headers=fresh_headers).status_code == 200
    assert client.get("/api/v1/auth/me", headers=keep_headers).status_code == 401
    assert login(client, password="AdminPass!12345").status_code == 401
    assert login(client, password="FreshPass!98765").status_code == 200


def test_wrong_current_password_attempts_are_counted(client):
    response = login(client)
    assert response.status_code == 200, response.text
    headers = {"Authorization": f"Bearer {response.json()['access_token']}"}
    for _ in range(5):
        wrong = client.post(
            "/api/v1/auth/password/change",
            headers=headers,
            json={"current_password": "WrongPass!123", "new_password": "FreshPass!98765"},
        )
        assert wrong.status_code == 401
    # The account is locked after repeated wrong current passwords.
    blocked = login(client)
    assert blocked.status_code == 423


def test_rbac_permissions(client, admin_headers):
    make_user(client, admin_headers, "viewer@test.local", "viewer")
    make_user(client, admin_headers, "analyst@test.local", "analyst")
    make_user(client, admin_headers, "auditor@test.local", "auditor")
    viewer = auth_headers(client, "viewer@test.local", USER_PASSWORD)
    analyst = auth_headers(client, "analyst@test.local", USER_PASSWORD)
    auditor = auth_headers(client, "auditor@test.local", USER_PASSWORD)

    assert client.get("/api/v1/dashboard/overview", headers=viewer).status_code == 200
    assert client.post("/api/v1/events/ingest", headers=viewer, json={}).status_code in (403, 422)
    assert client.post(
        "/api/v1/events/ingest",
        headers=viewer,
        json={"source_module": "identity", "category": "login_failure", "entity_id": "user:x"},
    ).status_code == 403
    assert client.post(
        "/api/v1/events/ingest",
        headers=analyst,
        json={"source_module": "identity", "category": "login_failure", "entity_id": "user:x"},
    ).status_code == 201
    assert client.get("/api/v1/audit", headers=viewer).status_code == 403
    assert client.get("/api/v1/audit", headers=analyst).status_code == 403
    assert client.get("/api/v1/audit", headers=auditor).status_code == 200
    assert client.post(
        "/api/v1/events/ingest",
        headers=auditor,
        json={"source_module": "identity", "category": "login_failure", "entity_id": "user:x"},
    ).status_code == 403
    assert client.get("/api/v1/users", headers=analyst).status_code == 403
    assert client.get("/api/v1/users", headers=admin_headers).status_code == 200


# tests/helpers and app modules are imported at the top.
def test_login_does_not_reveal_account_existence(client, admin_headers, monkeypatch):
    import app.api.routes.auth as auth_routes
    import app.core.security as security

    calls: list[str] = []
    original = security.verify_password

    def counting_verify(password: str, encoded: str) -> bool:
        calls.append(encoded.split("$", 1)[0])
        return original(password, encoded)

    monkeypatch.setattr(security, "verify_password", counting_verify)
    monkeypatch.setattr(auth_routes, "verify_password", counting_verify)
    unknown = login(client, "not-a-real-user@test.local", "WrongPass!123")
    assert unknown.status_code == 401
    assert unknown.json()["detail"] == "Invalid email or password."
    assert calls == ["scrypt"], "unknown account must still run a scrypt check"

    calls.clear()
    wrong = login(client, password="WrongPass!123")
    assert wrong.status_code == 401
    assert wrong.json()["detail"] == unknown.json()["detail"]
    assert calls == ["scrypt"]

    # An inactive account gives the same generic error to a wrong password.
    make_user(client, admin_headers, "pending@test.local", "viewer")
    from app.core.database import get_session_factory
    from app.models import User
    from sqlalchemy import select

    db = get_session_factory()()
    try:
        pending = db.scalars(select(User).where(User.email == "pending@test.local")).first()
        pending.is_active = False
        db.commit()
    finally:
        db.close()
    hidden = login(client, "pending@test.local", "WrongPass!123")
    assert hidden.status_code == 401
    assert hidden.json()["detail"] == "Invalid email or password."
    known = login(client, "pending@test.local", USER_PASSWORD)
    assert known.status_code == 403


def test_password_policy_and_unique_email(client, admin_headers):
    weak = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"email": "weak@test.local", "password": "short", "role": "viewer"},
    )
    assert weak.status_code == 422
    make_user(client, admin_headers, "dup@test.local", "viewer")
    duplicate = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"email": "dup@test.local", "password": "AnotherPass!123", "role": "viewer"},
    )
    assert duplicate.status_code == 409
