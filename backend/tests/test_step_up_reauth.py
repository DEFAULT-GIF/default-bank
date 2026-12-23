"""Step-up re-authentication tests for kill switch and privileged role changes."""
from __future__ import annotations

import time

from app.core.security import totp_code
from tests.helpers import ADMIN_PASSWORD, USER_PASSWORD, auth_headers, make_user


def _enable_mfa(client, headers: dict[str, str]) -> str:
    setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    code = totp_code(secret, int(time.time() // 30))
    enabled = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": code})
    assert enabled.status_code == 200, enabled.text
    return secret


def test_kill_switch_requires_password_or_fresh_totp(client, admin_headers):
    secret = _enable_mfa(client, admin_headers)
    url = "/api/v1/admin/security/emergency/revoke-sessions"

    # Missing proof is blocked with 403 + X-Step-Up-Required header.
    missing = client.post(url, headers=admin_headers, json={"reason": "incident response"})
    assert missing.status_code == 403
    assert missing.headers.get("x-step-up-required") == "password,totp"

    # Wrong password is rejected with 401.
    wrong = client.post(
        url,
        headers=admin_headers,
        json={"reason": "incident response", "current_password": "WrongPassword!99"},
    )
    assert wrong.status_code == 401

    # Fresh TOTP code succeeds and revokes sessions.
    counter = int(time.time() // 30)
    fresh_code = totp_code(secret, counter)
    ok = client.post(
        url,
        headers=admin_headers,
        json={"reason": "verified kill switch", "totp_code": fresh_code},
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "revoked"

    # Log back in with the NEXT time step and confirm replay of fresh_code is rejected.
    next_code = totp_code(secret, counter + 1)
    relogin = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@test.local", "password": ADMIN_PASSWORD, "totp_code": next_code},
    )
    assert relogin.status_code == 200, relogin.text
    fresh_headers = {"Authorization": f"Bearer {relogin.json()['access_token']}"}
    replayed = client.post(
        url,
        headers=fresh_headers,
        json={"reason": "replay attempt", "totp_code": fresh_code},
    )
    assert replayed.status_code == 401
    assert "already been used" in replayed.json()["detail"].lower()


def test_admin_role_change_requires_step_up_and_audits_without_secrets(client, admin_headers):
    target = make_user(client, admin_headers, "promote@test.local", "viewer")
    url = f"/api/v1/users/{target['id']}"

    # Role change without proof is blocked.
    blocked = client.patch(url, headers=admin_headers, json={"role": "admin"})
    assert blocked.status_code == 403
    assert blocked.headers.get("x-step-up-required") == "password,totp"

    # TOTP when MFA is not enabled returns 400.
    no_mfa = client.patch(url, headers=admin_headers, json={"role": "admin", "totp_code": "123456"})
    assert no_mfa.status_code == 400

    # Valid current password succeeds.
    promoted = client.patch(
        url,
        headers=admin_headers,
        json={"role": "admin", "current_password": ADMIN_PASSWORD},
    )
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["role"] == "admin"

    # Disabling an admin also requires step-up proof.
    assert client.patch(url, headers=admin_headers, json={"is_active": False}).status_code == 403
    assert (
        client.patch(
            url,
            headers=admin_headers,
            json={"is_active": False, "current_password": ADMIN_PASSWORD},
        ).status_code
        == 200
    )

    # Audit log records verification method and never contains credentials.
    audit = client.get("/api/v1/audit?action=auth.step_up_verified", headers=admin_headers)
    assert audit.status_code == 200
    assert audit.json()["total"] >= 2
    serialized = str(audit.json())
    assert ADMIN_PASSWORD not in serialized


def test_org_admin_role_change_requires_step_up(client, admin_headers):
    org_pass = "BankAdmin!12345"
    applied = client.post(
        "/api/v1/auth/register-organization",
        json={
            "organization_name": "StepUp Bank",
            "contact_email": "contact@stepup.test",
            "admin_full_name": "StepUp Admin",
            "admin_email": "admin@stepup.test",
            "admin_password": org_pass,
        },
    )
    assert applied.status_code == 201
    org_id = applied.json()["organization"]["id"]
    assert client.patch(
        f"/api/v1/organizations/{org_id}",
        headers=admin_headers,
        json={"status": "active"},
    ).status_code == 200
    org_admin = auth_headers(client, "admin@stepup.test", org_pass)
    staff = client.post(
        "/api/v1/org/users",
        headers=org_admin,
        json={"email": "staff@stepup.test", "password": USER_PASSWORD, "role": "org_viewer"},
    )
    assert staff.status_code == 201
    staff_url = f"/api/v1/org/users/{staff.json()['id']}"

    assert client.patch(staff_url, headers=org_admin, json={"role": "org_admin"}).status_code == 403
    ok = client.patch(
        staff_url,
        headers=org_admin,
        json={"role": "org_admin", "current_password": org_pass},
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["role"] == "org_admin"
