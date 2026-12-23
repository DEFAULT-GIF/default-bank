"""Security program controls: headers, access review, kill switch, honeytokens, app origin."""
from __future__ import annotations

from app.core.config import get_settings
from tests.helpers import ADMIN_PASSWORD, USER_PASSWORD, auth_headers, login, make_user


def test_isolation_headers_and_portal_app_headers(client):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers["cross-origin-opener-policy"] == "same-origin"
    assert health.headers["cross-origin-resource-policy"] == "same-origin"
    assert health.headers["x-permitted-cross-domain-policies"] == "none"

    missing = client.get("/api/v1/portal-apps/not-a-token/")
    assert missing.status_code == 404
    assert missing.headers["cross-origin-resource-policy"] == "cross-origin"
    assert "sandbox" in missing.headers["content-security-policy"]


def test_access_review_and_emergency_revoke(client, admin_headers):
    make_user(client, admin_headers, "analyst-kill@test.local", "analyst")
    analyst_headers = auth_headers(client, "analyst-kill@test.local", USER_PASSWORD)

    assert client.get("/api/v1/admin/security/access-review", headers=analyst_headers).status_code == 403
    review = client.get("/api/v1/admin/security/access-review", headers=admin_headers)
    assert review.status_code == 200, review.text
    body = review.json()
    assert body["summary"]["total_users"] >= 2
    assert body["summary"]["privileged_without_mfa"] >= 1
    analyst = next(item for item in body["items"] if item["email"] == "analyst-kill@test.local")
    assert analyst["privileged"] is True
    assert "privileged_without_mfa" in analyst["flags"]
    assert analyst["mfa_enabled"] is False

    denied = client.post(
        "/api/v1/admin/security/emergency/revoke-sessions",
        headers=analyst_headers,
        json={"reason": "analyst must not run the kill switch"},
    )
    assert denied.status_code == 403

    revoked = client.post(
        "/api/v1/admin/security/emergency/revoke-sessions",
        headers=admin_headers,
        json={"reason": "suspected session theft drill", "current_password": ADMIN_PASSWORD},
    )
    assert revoked.status_code == 200, revoked.text
    result = revoked.json()
    assert result["status"] == "revoked"
    assert result["scope"] == "all"
    assert result["users_affected"] >= 2
    assert result["sessions_revoked"] >= 2

    # Old tokens stop working immediately.
    assert client.get("/api/v1/auth/me", headers=analyst_headers).status_code == 401
    assert client.get("/api/v1/auth/me", headers=admin_headers).status_code == 401

    # Sign-in works again and the kill switch is in the audit trail.
    fresh = login(client)
    assert fresh.status_code == 200, fresh.text
    fresh_headers = {"Authorization": f"Bearer {fresh.json()['access_token']}"}
    audit = client.get(
        "/api/v1/audit?action=security.emergency.revoke_all", headers=fresh_headers
    )
    assert audit.status_code == 200
    assert audit.json()["total"] >= 1
    details = audit.json()["items"][0]["details"]
    assert details["reason"] == "suspected session theft drill"
    assert details["scope"] == "all"

    missing_org = client.post(
        "/api/v1/admin/security/emergency/revoke-sessions",
        headers=fresh_headers,
        json={"reason": "unknown scope", "organization_id": "missing-org"},
    )
    assert missing_org.status_code == 404


def test_honeytoken_login_and_canary_routes(client, admin_headers, monkeypatch):
    assert client.get("/api/v1/_canary/admin/export-keys").status_code == 404
    assert client.post("/api/v1/_canary/db-dump").status_code == 404

    monkeypatch.setenv("HONEYTOKEN_EMAILS", "decoy-admin@test.local")
    get_settings.cache_clear()
    trap = login(client, "decoy-admin@test.local", "AnyPassword!123")
    assert trap.status_code == 401
    assert trap.json()["detail"] == "Invalid email or password."

    audit = client.get(
        "/api/v1/audit?action=security.honeytoken.tripped", headers=admin_headers
    )
    assert audit.status_code == 200, audit.text
    items = audit.json()["items"]
    assert len(items) >= 3
    kinds = {item["details"].get("kind") for item in items}
    assert {"login", "canary_route"} <= kinds
    assert all(item["resource_type"] == "honeytoken" for item in items)
    get_settings.cache_clear()


def test_new_device_or_network_login_is_flagged(client):
    first = login(client)
    assert first.status_code == 200, first.text
    assert first.json()["new_device"] is False

    second = client.post(
        "/api/v1/auth/login",
        headers={"User-Agent": "fresh-browser/9.9"},
        json={"email": "admin@test.local", "password": "AdminPass!12345"},
    )
    assert second.status_code == 200, second.text
    assert second.json()["new_device"] is True
    headers = {"Authorization": f"Bearer {second.json()['access_token']}"}
    audit = client.get("/api/v1/audit?action=auth.login_new_device", headers=headers)
    assert audit.status_code == 200
    assert audit.json()["total"] == 1
    assert audit.json()["items"][0]["details"]["ua_hash"]
    assert audit.json()["items"][0]["actor"] == "admin@test.local"


def test_apps_public_origin_is_used_for_launch_links(client, admin_headers, monkeypatch):
    from tests.test_demo_apps import _add_staff, _make_org

    monkeypatch.setenv("APPS_PUBLIC_ORIGIN", "https://apps.example.test/")
    get_settings.cache_clear()
    _, org_admin = _make_org(client, admin_headers, "Origin Bank", "originbank")
    org_admin2 = _add_staff(client, org_admin, "admin2@originbank.test", "org_admin")

    imported = client.post("/api/v1/org/demo-apps/mobile-banking/import", headers=org_admin)
    assert imported.status_code == 201, imported.text
    app_id = imported.json()["id"]
    approved = client.post(f"/api/v1/org/apps/{app_id}/bundle/approve", headers=org_admin2)
    assert approved.status_code == 200, approved.text
    launched = client.post(f"/api/v1/org/apps/{app_id}/launch", headers=org_admin)
    assert launched.status_code == 200, launched.text
    url = launched.json()["url"]
    assert url.startswith("https://apps.example.test/api/v1/portal-apps/")
    # The signed token still validates on the app path.
    path = "/" + url.split("https://apps.example.test/", 1)[1]
    served = client.get(path)
    assert served.status_code == 200, served.text
    assert "no real money" in served.content.decode("utf-8").lower()
    get_settings.cache_clear()
