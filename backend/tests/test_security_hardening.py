"""Code-level hardening: cookie sessions, CSRF, scrypt hashing and encrypted MFA secrets."""
from __future__ import annotations

import hashlib
import time

from sqlalchemy import select

from app.core.security import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    decrypt_totp_secret,
    totp_code,
    verify_password,
)
from tests.helpers import ADMIN_EMAIL, USER_PASSWORD, auth_headers, login, make_user


def test_cookie_login_csrf_and_logout(client):
    response = login(client)
    assert response.status_code == 200, response.text
    cookies = response.headers.get_list("set-cookie")
    session_cookie = next(item for item in cookies if item.startswith(f"{SESSION_COOKIE_NAME}="))
    csrf_cookie = next(item for item in cookies if item.startswith(f"{CSRF_COOKIE_NAME}="))
    assert "httponly" in session_cookie.lower()
    assert "samesite=strict" in session_cookie.lower()
    assert "httponly" not in csrf_cookie.lower()
    assert "samesite=strict" in csrf_cookie.lower()

    # The browser can use the HttpOnly cookie without any Authorization header.
    assert client.get("/api/v1/auth/me").status_code == 200

    # Unsafe cookie requests need the per-session CSRF header.
    blocked = client.post("/api/v1/org/apps", json={"name": "Should Fail"})
    assert blocked.status_code == 403
    assert "csrf" in blocked.json()["detail"].lower()
    csrf_token = client.cookies.get(CSRF_COOKIE_NAME)
    assert csrf_token
    allowed = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token})
    assert allowed.status_code == 200, allowed.text
    assert client.get("/api/v1/auth/me").status_code == 401

    # Bearer API clients still work without a CSRF header.
    token = login(client).json()["access_token"]
    bearer = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/v1/auth/logout", headers=bearer).status_code == 200
    assert client.get("/api/v1/auth/me", headers=bearer).status_code == 401


def test_scrypt_hashing_and_legacy_upgrade(client, admin_headers):
    make_user(client, admin_headers, "legacy@test.local", "viewer")
    from app.core.database import get_session_factory
    from app.models import User

    db = get_session_factory()()
    try:
        user = db.scalars(select(User).where(User.email == "legacy@test.local")).first()
        assert user is not None
        assert user.hashed_password.startswith("scrypt$")
        assert verify_password(USER_PASSWORD, user.hashed_password)

        # Simulate an old PBKDF2 hash stored before this change.
        iterations = 2000
        salt = b"legacy-salt-1234"
        digest = hashlib.pbkdf2_hmac("sha256", USER_PASSWORD.encode(), salt, iterations)
        legacy = f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"
        user.hashed_password = legacy
        db.commit()
    finally:
        db.close()

    assert login(client, "legacy@test.local", USER_PASSWORD).status_code == 200
    db = get_session_factory()()
    try:
        user = db.scalars(select(User).where(User.email == "legacy@test.local")).first()
        assert user is not None
        assert user.hashed_password.startswith("scrypt$")
        assert user.hashed_password != legacy
        assert verify_password(USER_PASSWORD, user.hashed_password)
    finally:
        db.close()


def test_totp_secret_is_encrypted_at_rest_and_legacy_secret_upgrades(client, admin_headers):
    headers = auth_headers(client)
    setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]

    from app.core.database import get_session_factory
    from app.models import User

    db = get_session_factory()()
    try:
        admin = db.scalars(select(User).where(User.email == ADMIN_EMAIL)).first()
        assert admin is not None
        assert admin.totp_secret is not None
        assert admin.totp_secret.startswith("enc:v1:")
        assert secret not in admin.totp_secret
        assert decrypt_totp_secret(admin.totp_secret) == secret
    finally:
        db.close()

    counter = int(time.time() // 30)
    enabled = client.post(
        "/api/v1/auth/mfa/enable", headers=headers, json={"code": totp_code(secret, counter)}
    )
    assert enabled.status_code == 200, enabled.text
    # A later login requires the code and succeeds with the encrypted secret.
    assert login(client).status_code == 401
    logged_in = login(client, totp_code=totp_code(secret, counter + 1))
    assert logged_in.status_code == 200, logged_in.text

    # Simulate a legacy plaintext secret; login must work and encrypt it in place.
    db = get_session_factory()()
    try:
        admin = db.scalars(select(User).where(User.email == ADMIN_EMAIL)).first()
        assert admin is not None
        admin.mfa_enabled = True
        admin.totp_secret = secret
        admin.totp_last_counter = None
        db.commit()
    finally:
        db.close()

    upgraded = login(client, totp_code=totp_code(secret, counter))
    assert upgraded.status_code == 200, upgraded.text
    db = get_session_factory()()
    try:
        admin = db.scalars(select(User).where(User.email == ADMIN_EMAIL)).first()
        assert admin is not None
        assert admin.totp_secret is not None
        assert admin.totp_secret.startswith("enc:v1:")
    finally:
        db.close()
