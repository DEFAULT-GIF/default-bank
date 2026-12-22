"""Built-in demo banking apps: import, scan, two-admin approval, launch and download."""
from __future__ import annotations

import io
import zipfile
from urllib.parse import urlsplit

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


def test_demo_catalog_and_import_roles(client, admin_headers):
    _, alpha_admin = _make_org(client, admin_headers, "Alpha Bank", "alpha")
    alpha_analyst = _add_staff(client, alpha_admin, "analyst@alpha.test", "org_analyst")
    alpha_viewer = _add_staff(client, alpha_admin, "viewer@alpha.test", "org_viewer")

    assert client.get("/api/v1/org/demo-apps", headers=admin_headers).status_code == 403
    assert client.get("/api/v1/org/demo-apps", headers=alpha_analyst).status_code == 403
    assert client.get("/api/v1/org/demo-apps", headers=alpha_viewer).status_code == 403
    catalog = client.get("/api/v1/org/demo-apps", headers=alpha_admin)
    assert catalog.status_code == 200, catalog.text
    ids = [item["id"] for item in catalog.json()["items"]]
    assert ids == ["mobile-banking", "transfer-desk", "spending-insights"]
    for item in catalog.json()["items"]:
        assert "demo" in item["name"].lower()
        assert "no real money" in item["summary"].lower()

    import_url = "/api/v1/org/demo-apps/mobile-banking/import"
    assert client.post(import_url, headers=admin_headers).status_code == 403
    assert client.post(import_url, headers=alpha_analyst).status_code == 403
    assert client.post(import_url, headers=alpha_viewer).status_code == 403
    assert (
        client.post("/api/v1/org/demo-apps/unknown-app/import", headers=alpha_admin).status_code
        == 404
    )

    first = client.post(import_url, headers=alpha_admin)
    assert first.status_code == 201, first.text
    app = first.json()
    assert app["name"] == "Demo Mobile Banking"
    assert app["slug"] == "demo-mobile-banking"
    assert app["is_demo"] is True
    assert app["has_bundle"] is True
    assert app["bundle_status"] == "pending"
    assert app["bundle_uploaded_by"] == "admin@alpha.test"
    assert app["bundle_scan_summary"]["status"] == "passed"
    assert app["bundle_scan_summary"]["blocking_count"] == 0
    assert app["bundle_scan_summary"]["warning_count"] == 0
    assert "no real money" in app["description"].lower()

    assert client.post(import_url, headers=alpha_admin).status_code == 409


def test_demo_apps_follow_scan_and_two_admin_approval(client, admin_headers):
    _, alpha_admin = _make_org(client, admin_headers, "Alpha Bank", "alpha")
    alpha_admin2 = _add_staff(client, alpha_admin, "admin2@alpha.test", "org_admin")
    alpha_viewer = _add_staff(client, alpha_admin, "viewer@alpha.test", "org_viewer")

    catalog = client.get("/api/v1/org/demo-apps", headers=alpha_admin).json()["items"]
    imported: list[dict] = []
    for item in catalog:
        response = client.post(f"/api/v1/org/demo-apps/{item['id']}/import", headers=alpha_admin)
        assert response.status_code == 201, (item["id"], response.text)
        body = response.json()
        assert body["is_demo"] is True
        assert body["bundle_status"] == "pending"
        assert body["bundle_scan_summary"]["status"] == "passed", body["bundle_scan_summary"]
        imported.append(body)

    # Pending demo apps are not launchable, downloadable or visible to members.
    first_app = imported[0]
    launch_url = f"/api/v1/org/apps/{first_app['id']}/launch"
    download_url = f"/api/v1/org/apps/{first_app['id']}/download"
    approve_url = f"/api/v1/org/apps/{first_app['id']}/bundle/approve"
    assert client.post(launch_url, headers=alpha_viewer).status_code == 409
    assert client.get(download_url, headers=alpha_admin).status_code == 409
    assert client.get("/api/v1/org/apps", headers=alpha_viewer).json()["total"] == 0
    assert client.post(approve_url, headers=alpha_admin).status_code == 403

    approved = client.post(approve_url, headers=alpha_admin2)
    assert approved.status_code == 200, approved.text
    assert approved.json()["bundle_status"] == "approved"
    assert approved.json()["is_demo"] is True
    assert approved.json()["bundle_approved_by"] == "admin2@alpha.test"

    assert client.get("/api/v1/org/apps", headers=alpha_viewer).json()["total"] >= 1
    launched = client.post(launch_url, headers=alpha_viewer)
    assert launched.status_code == 200, launched.text
    body = launched.json()
    assert body["mode"] == "bundle"
    static_path = urlsplit(body["url"]).path

    index = client.get(static_path)
    assert index.status_code == 200, index.text
    text = index.content.decode("utf-8").lower()
    assert "demo" in text
    assert "no real money" in text
    assert "not a real account" in text
    assert "sandbox" in index.headers["content-security-policy"]

    script = client.get(static_path.rstrip("/") + "/app.js")
    assert script.status_code == 200
    assert b"not connected to any bank" in script.content

    downloaded = client.get(download_url, headers=alpha_admin)
    assert downloaded.status_code == 200, downloaded.text
    with zipfile.ZipFile(io.BytesIO(downloaded.content)) as archive:
        assert {"index.html", "style.css", "app.js", "defaultbank-release.json"} <= set(
            archive.namelist()
        )

    audit = client.get("/api/v1/audit?page_size=100", headers=admin_headers).json()["items"]
    actions = {item["action"] for item in audit}
    assert {
        "org.app.created",
        "org.app.bundle_uploaded",
        "org.app.bundle_approved",
        "org.app.downloaded",
    } <= actions
    upload_events = [
        item
        for item in audit
        if item["action"] == "org.app.bundle_uploaded" and item["details"].get("demo_id")
    ]
    assert {item["details"]["demo_id"] for item in upload_events} == {
        "mobile-banking",
        "transfer-desk",
        "spending-insights",
    }
