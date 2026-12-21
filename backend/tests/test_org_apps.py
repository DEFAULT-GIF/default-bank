"""Organization bank apps: CRUD, roles, tenant isolation, URL safety and audits."""
from __future__ import annotations

from tests.helpers import auth_headers

ORG_ADMIN_PASSWORD = "BankAdmin!12345"
ORG_STAFF_PASSWORD = "UserPass!12345"


def _make_org(client, admin_headers, name: str, email_prefix: str):
    applied = client.post(
        "/api/v1/auth/register-organization",
        json={
            "organization_name": name,
            "contact_email": f"contact@{email_prefix}.test",
            "admin_full_name": f"{name} Admin",
            "admin_email": f"admin@{email_prefix}.test",
            "admin_password": ORG_ADMIN_PASSWORD,
        },
    )
    assert applied.status_code == 201, applied.text
    org = applied.json()["organization"]
    approved = client.patch(
        f"/api/v1/organizations/{org['id']}",
        headers=admin_headers,
        json={"status": "active"},
    )
    assert approved.status_code == 200, approved.text
    admin = auth_headers(client, f"admin@{email_prefix}.test", ORG_ADMIN_PASSWORD)
    return org, admin


def _add_staff(client, org_admin, email: str, role: str):
    created = client.post(
        "/api/v1/org/users",
        headers=org_admin,
        json={"email": email, "password": ORG_STAFF_PASSWORD, "role": role},
    )
    assert created.status_code == 201, created.text
    return auth_headers(client, email, ORG_STAFF_PASSWORD)


def test_org_apps_crud_roles_isolation_and_audit(client, admin_headers):
    org_a, alpha_admin = _make_org(client, admin_headers, "Alpha Bank", "alpha")
    org_b, beta_admin = _make_org(client, admin_headers, "Beta Bank", "beta")
    alpha_analyst = _add_staff(client, alpha_admin, "analyst@alpha.test", "org_analyst")
    alpha_viewer = _add_staff(client, alpha_admin, "viewer@alpha.test", "org_viewer")

    assert client.get("/api/v1/org/apps", headers=alpha_admin).json()["total"] == 0
    assert client.get("/api/v1/org/apps", headers=admin_headers).status_code == 403

    payload = {
        "name": "  Alpha   Portal ",
        "embed_url": "https://App.Alpha-Bank.example/portal?tab=home",
        "description": "Customer operations app",
    }
    assert client.post("/api/v1/org/apps", headers=alpha_analyst, json=payload).status_code == 403
    assert client.post("/api/v1/org/apps", headers=alpha_viewer, json=payload).status_code == 403

    created = client.post("/api/v1/org/apps", headers=alpha_admin, json=payload)
    assert created.status_code == 201, created.text
    app = created.json()
    assert app["organization_id"] == org_a["id"]
    assert app["name"] == "Alpha Portal"
    assert app["slug"] == "alpha-portal"
    assert app["embed_url"] == "https://app.alpha-bank.example/portal?tab=home"
    assert app["is_active"] is True
    assert app["created_by"] == "admin@alpha.test"

    # All members of the organization see an active app. Other organizations do not.
    assert client.get("/api/v1/org/apps", headers=alpha_viewer).json()["total"] == 1
    assert client.get("/api/v1/org/apps", headers=beta_admin).json()["total"] == 0
    assert (
        client.patch(
            f"/api/v1/org/apps/{app['id']}", headers=beta_admin, json={"is_active": False}
        ).status_code
        == 404
    )
    assert client.delete(f"/api/v1/org/apps/{app['id']}", headers=beta_admin).status_code == 404
    assert (
        client.patch(
            f"/api/v1/org/apps/{app['id']}", headers=alpha_analyst, json={"is_active": False}
        ).status_code
        == 403
    )
    assert client.delete(f"/api/v1/org/apps/{app['id']}", headers=alpha_viewer).status_code == 403

    # Disabled apps are hidden from non-admin members but stay visible to org admins.
    disabled = client.patch(
        f"/api/v1/org/apps/{app['id']}", headers=alpha_admin, json={"is_active": False}
    )
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["is_active"] is False
    assert client.get("/api/v1/org/apps", headers=alpha_viewer).json()["total"] == 0
    assert client.get("/api/v1/org/apps", headers=alpha_analyst).json()["total"] == 0
    assert client.get("/api/v1/org/apps", headers=alpha_admin).json()["total"] == 1

    updated = client.patch(
        f"/api/v1/org/apps/{app['id']}",
        headers=alpha_admin,
        json={
            "name": "Alpha Teller App",
            "embed_url": "https://teller.alpha-bank.example/",
            "description": "Teller workspace",
            "is_active": True,
        },
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["name"] == "Alpha Teller App"
    assert updated.json()["slug"] == "alpha-portal"
    assert updated.json()["embed_url"] == "https://teller.alpha-bank.example/"
    assert client.get("/api/v1/org/apps", headers=alpha_viewer).json()["total"] == 1

    # Duplicate names in one organization get unique slugs; other organizations start fresh.
    second = client.post(
        "/api/v1/org/apps",
        headers=alpha_admin,
        json={"name": "Alpha Teller App", "embed_url": "https://second.alpha-bank.example/"},
    )
    assert second.status_code == 201, second.text
    assert second.json()["slug"] == "alpha-teller-app"
    other_org_app = client.post(
        "/api/v1/org/apps",
        headers=beta_admin,
        json={"name": "Alpha Teller App", "embed_url": "https://beta.example/app"},
    )
    assert other_org_app.status_code == 201
    assert other_org_app.json()["slug"] == "alpha-teller-app"

    no_change = client.patch(f"/api/v1/org/apps/{app['id']}", headers=alpha_admin, json={})
    assert no_change.status_code == 422
    missing = client.patch(
        "/api/v1/org/apps/does-not-exist", headers=alpha_admin, json={"is_active": True}
    )
    assert missing.status_code == 404

    removed = client.delete(f"/api/v1/org/apps/{app['id']}", headers=alpha_admin)
    assert removed.status_code == 204
    assert client.delete(f"/api/v1/org/apps/{app['id']}", headers=alpha_admin).status_code == 404
    assert client.get("/api/v1/org/apps", headers=alpha_admin).json()["total"] == 1

    audit = client.get("/api/v1/audit?page_size=100", headers=admin_headers).json()["items"]
    actions = {item["action"] for item in audit}
    assert {"org.app.created", "org.app.updated", "org.app.deleted"} <= actions
    app_audits = [item for item in audit if item["action"].startswith("org.app.")]
    assert {item["details"].get("organization_id") for item in app_audits} == {
        org_a["id"],
        org_b["id"],
    }


def test_org_app_url_and_input_validation(client, admin_headers):
    _, alpha_admin = _make_org(client, admin_headers, "Alpha Bank", "alpha")
    bad_urls = [
        "http://app.alpha-bank.example/portal",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "https://user:secret@app.alpha-bank.example/",
        "https://127.0.0.1/app",
        "https://[::1]/app",
        "https://localhost/app",
        "https://intranet/app",
        "https://printer.local/app",
        "https://service.internal/app",
        "https://app.alpha-bank.example:8443/app",
        "https://app.alpha-bank.example/with space",
        "https://app.alpha-bank.example/" + "a" * 2100,
    ]
    for url in bad_urls:
        response = client.post(
            "/api/v1/org/apps",
            headers=alpha_admin,
            json={"name": "Bad App", "embed_url": url},
        )
        assert response.status_code == 422, (url, response.text)

    for bad_name in ("", "A", "   "):
        response = client.post(
            "/api/v1/org/apps",
            headers=alpha_admin,
            json={"name": bad_name, "embed_url": "https://app.alpha-bank.example/"},
        )
        assert response.status_code == 422, bad_name

    # The platform's own frontend origin is rejected (CORS origins in test config).
    own = client.post(
        "/api/v1/org/apps",
        headers=alpha_admin,
        json={"name": "Own App", "embed_url": "https://localhost:5173/app"},
    )
    assert own.status_code == 422

    valid = client.post(
        "/api/v1/org/apps",
        headers=alpha_admin,
        json={"name": "Portal", "embed_url": "https://app.alpha-bank.example:443/portal"},
    )
    assert valid.status_code == 201, valid.text
    assert valid.json()["embed_url"] == "https://app.alpha-bank.example/portal"


def test_org_app_limit(client, admin_headers):
    _, alpha_admin = _make_org(client, admin_headers, "Alpha Bank", "alpha")
    for index in range(20):
        created = client.post(
            "/api/v1/org/apps",
            headers=alpha_admin,
            json={"name": f"App {index}", "embed_url": f"https://app{index}.alpha-bank.example/"},
        )
        assert created.status_code == 201, (index, created.text)
    extra = client.post(
        "/api/v1/org/apps",
        headers=alpha_admin,
        json={"name": "App 21", "embed_url": "https://app21.alpha-bank.example/"},
    )
    assert extra.status_code == 409
