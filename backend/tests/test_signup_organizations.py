"""Self-signup, organization (bank/office) accounts and request-abuse limits."""
from __future__ import annotations

from tests.helpers import auth_headers, login

ORG_ADMIN_PASSWORD = "BankAdmin!12345"
ORG_STAFF_PASSWORD = "UserPass!12345"


def test_self_signup_requires_admin_approval(client, admin_headers):
    created = client.post(
        "/api/v1/auth/register",
        json={
            "email": "New.User@Test.local",
            "full_name": "New User",
            "password": "NewUserPass!12345",
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["status"] == "pending_approval"

    duplicate = client.post(
        "/api/v1/auth/register",
        json={"email": "new.user@test.local", "password": "NewUserPass!12345"},
    )
    assert duplicate.status_code == 409
    weak = client.post(
        "/api/v1/auth/register",
        json={"email": "weak@test.local", "password": "short"},
    )
    assert weak.status_code == 422
    bad_email = client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "password": "NewUserPass!12345"},
    )
    assert bad_email.status_code == 422

    pending = login(client, "new.user@test.local", "NewUserPass!12345")
    assert pending.status_code == 403

    users = client.get("/api/v1/users", headers=admin_headers).json()["items"]
    target = next(item for item in users if item["email"] == "new.user@test.local")
    assert target["role"] == "viewer"
    assert target["is_active"] is False
    assert target["organization_id"] is None

    activated = client.patch(
        f"/api/v1/users/{target['id']}", headers=admin_headers, json={"is_active": True}
    )
    assert activated.status_code == 200
    headers = auth_headers(client, "new.user@test.local", "NewUserPass!12345")
    assert client.get("/api/v1/dashboard/overview", headers=headers).status_code == 200
    assert client.get("/api/v1/users", headers=headers).status_code == 403
    assert client.get("/api/v1/org/me", headers=headers).status_code == 403


def test_organization_apply_approval_and_tenant_isolation(client, admin_headers):
    def apply(name: str, contact: str, admin_email: str):
        return client.post(
            "/api/v1/auth/register-organization",
            json={
                "organization_name": name,
                "contact_email": contact,
                "admin_full_name": "Org Admin",
                "admin_email": admin_email,
                "admin_password": ORG_ADMIN_PASSWORD,
                "notes": "Test application",
            },
        )

    alpha = apply("Alpha Bank", "contact@alpha.test", "admin@alpha.test")
    assert alpha.status_code == 201, alpha.text
    org_a = alpha.json()["organization"]
    assert org_a["status"] == "pending"
    assert org_a["slug"] == "alpha-bank"

    beta = apply("Alpha Bank", "contact@beta.test", "admin@beta.test")
    assert beta.status_code == 201, beta.text
    org_b = beta.json()["organization"]
    assert org_b["slug"] == "alpha-bank-2"

    duplicate_admin = apply("Gamma Bank", "contact@gamma.test", "admin@alpha.test")
    assert duplicate_admin.status_code == 409

    assert login(client, "admin@alpha.test", ORG_ADMIN_PASSWORD).status_code == 403

    approved_a = client.patch(
        f"/api/v1/organizations/{org_a['id']}", headers=admin_headers, json={"status": "active"}
    )
    assert approved_a.status_code == 200, approved_a.text
    assert approved_a.json()["status"] == "active"
    assert approved_a.json()["user_count"] == 1
    assert approved_a.json()["approved_by"] == "admin@test.local"
    assert (
        client.patch(
            f"/api/v1/organizations/{org_b['id']}", headers=admin_headers, json={"status": "active"}
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/v1/organizations/{org_a['id']}",
            headers=admin_headers,
            json={"status": "bogus"},
        ).status_code
        == 422
    )

    alpha_admin = auth_headers(client, "admin@alpha.test", ORG_ADMIN_PASSWORD)
    beta_admin = auth_headers(client, "admin@beta.test", ORG_ADMIN_PASSWORD)

    for path in (
        "/api/v1/dashboard/overview",
        "/api/v1/events",
        "/api/v1/users",
        "/api/v1/audit",
        "/api/v1/organizations",
        "/api/v1/export/events",
        "/api/v1/incidents",
        "/api/v1/risk/overview",
    ):
        assert client.get(path, headers=alpha_admin).status_code == 403, path

    me = client.get("/api/v1/org/me", headers=alpha_admin)
    assert me.status_code == 200, me.text
    assert me.json()["organization"]["name"] == "Alpha Bank"
    assert me.json()["stats"]["users"] == 1

    created_analyst = client.post(
        "/api/v1/org/users",
        headers=alpha_admin,
        json={
            "email": "analyst@alpha.test",
            "full_name": "Alpha Analyst",
            "password": ORG_STAFF_PASSWORD,
            "role": "org_analyst",
        },
    )
    assert created_analyst.status_code == 201, created_analyst.text
    assert created_analyst.json()["organization_id"] == org_a["id"]
    alpha_analyst = auth_headers(client, "analyst@alpha.test", ORG_STAFF_PASSWORD)

    created_viewer = client.post(
        "/api/v1/org/users",
        headers=alpha_admin,
        json={
            "email": "viewer@alpha.test",
            "password": ORG_STAFF_PASSWORD,
            "role": "org_viewer",
        },
    )
    assert created_viewer.status_code == 201
    alpha_viewer = auth_headers(client, "viewer@alpha.test", ORG_STAFF_PASSWORD)
    assert client.get("/api/v1/org/users", headers=alpha_viewer).status_code == 403
    assert client.get("/api/v1/org/events", headers=alpha_viewer).status_code == 200
    assert (
        client.post(
            "/api/v1/org/events/ingest",
            headers=alpha_viewer,
            json={
                "source_module": "identity",
                "category": "login_failure",
                "entity_id": "user:alpha-viewer",
            },
        ).status_code
        == 403
    )
    assert client.patch(
        f"/api/v1/org/users/{created_analyst.json()['id']}",
        headers=alpha_admin,
        json={"role": "admin"},
    ).status_code == 422
    duplicate_org_user = client.post(
        "/api/v1/org/users",
        headers=alpha_admin,
        json={"email": "admin@beta.test", "password": ORG_STAFF_PASSWORD, "role": "org_viewer"},
    )
    assert duplicate_org_user.status_code == 409

    results = []
    for index in range(5):
        response = client.post(
            "/api/v1/org/events/ingest",
            headers=alpha_analyst,
            json={
                "source_module": "identity",
                "category": "login_failure",
                "severity": "low",
                "entity_id": "user:alpha-1",
                "title": f"Alpha failed login {index}",
                "metadata": {"email": "customer@alpha.test", "reason": "bad_password"},
                "is_synthetic": True,
            },
        )
        assert response.status_code == 201, response.text
        results.append(response.json())
    last = results[-1]
    assert last["incident"] is not None
    alpha_incident_id = last["incident"]["id"]
    assert last["event"]["organization_id"] == org_a["id"]

    beta_event = client.post(
        "/api/v1/org/events/ingest",
        headers=beta_admin,
        json={
            "source_module": "identity",
            "category": "login_failure",
            "severity": "low",
            "entity_id": "user:beta-1",
            "title": "Beta event",
            "metadata": {"reason": "bad_password"},
            "is_synthetic": True,
        },
    )
    assert beta_event.status_code == 201

    alpha_events = client.get("/api/v1/org/events?page_size=100", headers=alpha_admin).json()
    assert alpha_events["total"] == 5
    assert all(item["organization_id"] == org_a["id"] for item in alpha_events["items"])
    assert all(item["entity_id"] != "user:beta-1" for item in alpha_events["items"])
    alpha_incidents = client.get("/api/v1/org/incidents", headers=alpha_admin).json()
    assert alpha_incidents["total"] == 1
    assert alpha_incidents["items"][0]["id"] == alpha_incident_id
    detail = client.get(f"/api/v1/org/incidents/{alpha_incident_id}", headers=alpha_admin)
    assert detail.status_code == 200
    assert detail.json()["events"]
    assert all(item["organization_id"] == org_a["id"] for item in detail.json()["events"])

    assert client.get("/api/v1/org/incidents", headers=beta_admin).json()["total"] == 0
    assert client.get("/api/v1/org/events", headers=beta_admin).json()["total"] == 1
    assert (
        client.get(f"/api/v1/org/incidents/{alpha_incident_id}", headers=beta_admin).status_code
        == 404
    )

    alpha_users = client.get("/api/v1/org/users", headers=alpha_admin).json()["items"]
    analyst_id = next(item["id"] for item in alpha_users if item["email"] == "analyst@alpha.test")
    assert (
        client.patch(
            f"/api/v1/org/users/{analyst_id}", headers=beta_admin, json={"is_active": False}
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"/api/v1/org/users/{analyst_id}", headers=beta_admin, json={"role": "org_admin"}
        ).status_code
        == 404
    )
    admin_id = next(item["id"] for item in alpha_users if item["email"] == "admin@alpha.test")
    assert (
        client.patch(
            f"/api/v1/org/users/{admin_id}", headers=alpha_admin, json={"is_active": False}
        ).status_code
        == 400
    )
    assert (
        client.patch(
            f"/api/v1/org/users/{admin_id}", headers=alpha_admin, json={"role": "org_viewer"}
        ).status_code
        == 400
    )
    # Org admins cannot create platform-role users through the platform user route.
    assert (
        client.post(
            "/api/v1/users",
            headers=alpha_admin,
            json={
                "email": "escalate@alpha.test",
                "password": ORG_STAFF_PASSWORD,
                "role": "admin",
            },
        ).status_code
        == 403
    )

    listing = client.get("/api/v1/organizations", headers=admin_headers)
    assert listing.status_code == 200
    assert listing.json()["total"] >= 2
    detail_org = client.get(f"/api/v1/organizations/{org_a['id']}", headers=admin_headers)
    assert detail_org.status_code == 200
    assert len(detail_org.json()["users"]) == 3

    suspended = client.patch(
        f"/api/v1/organizations/{org_a['id']}", headers=admin_headers, json={"status": "suspended"}
    )
    assert suspended.status_code == 200
    assert suspended.json()["status"] == "suspended"
    assert client.get("/api/v1/org/me", headers=alpha_admin).status_code == 401
    assert login(client, "admin@alpha.test", ORG_ADMIN_PASSWORD).status_code == 403
    assert client.get("/api/v1/org/me", headers=beta_admin).status_code == 200


def test_registration_rate_limit_and_closed_option(app_env, monkeypatch):
    monkeypatch.setenv("REGISTER_RATE_LIMIT_PER_MINUTE", "2")
    from fastapi.testclient import TestClient

    from app.core.config import get_settings
    from app.core.database import reset_engine
    from app.core.rate_limit import limiter
    from app.main import create_app

    get_settings.cache_clear()
    reset_engine()
    limiter.reset()
    with TestClient(create_app()) as client:
        first = client.post(
            "/api/v1/auth/register",
            json={"email": "rate1@test.local", "password": "RateLimitPass!123"},
        )
        assert first.status_code == 201
        second = client.post(
            "/api/v1/auth/register",
            json={"email": "rate2@test.local", "password": "RateLimitPass!123"},
        )
        assert second.status_code == 201
        third = client.post(
            "/api/v1/auth/register",
            json={"email": "rate3@test.local", "password": "RateLimitPass!123"},
        )
        assert third.status_code == 429
        assert "retry-after" in third.headers

    monkeypatch.setenv("REGISTRATION_ENABLED", "0")
    get_settings.cache_clear()
    reset_engine()
    limiter.reset()
    with TestClient(create_app()) as client:
        closed = client.post(
            "/api/v1/auth/register",
            json={"email": "closed@test.local", "password": "RateLimitPass!123"},
        )
        assert closed.status_code == 403
        closed_org = client.post(
            "/api/v1/auth/register-organization",
            json={
                "organization_name": "Closed Bank",
                "contact_email": "contact@closed.test",
                "admin_email": "admin@closed.test",
                "admin_password": ORG_ADMIN_PASSWORD,
            },
        )
        assert closed_org.status_code == 403


def test_oversized_request_body_is_rejected(client):
    response = client.post(
        "/api/v1/auth/login",
        content=b"x" * 70000,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert "too large" in response.json()["detail"].lower()
