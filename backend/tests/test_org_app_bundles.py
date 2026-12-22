"""Uploaded bank app bundles: safe ZIP handling, signed launch, branded download, audits."""
from __future__ import annotations

import io
import json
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


def _zip(entries: dict[str, bytes], *, symlink: str | None = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            archive.writestr(info, b"/etc/passwd")
    return buffer.getvalue()


def test_app_bundle_upload_launch_download_and_audit(client, admin_headers):
    org_a, alpha_admin = _make_org(client, admin_headers, "Alpha Bank", "alpha")
    _, beta_admin = _make_org(client, admin_headers, "Beta Bank", "beta")
    alpha_viewer = _add_staff(client, alpha_admin, "viewer@alpha.test", "org_viewer")
    alpha_analyst = _add_staff(client, alpha_admin, "analyst@alpha.test", "org_analyst")
    alpha_admin2 = _add_staff(client, alpha_admin, "admin2@alpha.test", "org_admin")

    created = client.post(
        "/api/v1/org/apps", headers=alpha_admin, json={"name": "Mobile App"}
    )
    assert created.status_code == 201, created.text
    app = created.json()
    assert app["embed_url"] == ""
    assert app["has_bundle"] is False
    app_id = app["id"]
    bundle_url = f"/api/v1/org/apps/{app_id}/bundle"
    launch_url = f"/api/v1/org/apps/{app_id}/launch"
    download_url = f"/api/v1/org/apps/{app_id}/download"

    assert client.post(launch_url, headers=alpha_viewer).status_code == 409
    assert client.get(download_url, headers=alpha_admin).status_code == 404

    bundle = _zip(
        {
            "index.html": b"<!doctype html><title>Alpha App</title><h1>Alpha</h1>",
            "app.js": b"console.log('alpha app');",
            "style.css": b"body { color: #123; }",
            "logo.svg": b"<svg xmlns='http://www.w3.org/2000/svg'/>",
        }
    )
    zip_headers = {"Content-Type": "application/zip"}
    assert (
        client.post(
            bundle_url, headers={**alpha_viewer, **zip_headers}, content=bundle
        ).status_code
        == 403
    )
    assert (
        client.post(
            bundle_url, headers={**alpha_analyst, **zip_headers}, content=bundle
        ).status_code
        == 403
    )
    assert (
        client.post(
            bundle_url, headers={**beta_admin, **zip_headers}, content=bundle
        ).status_code
        == 404
    )

    uploaded = client.post(bundle_url, headers={**alpha_admin, **zip_headers}, content=bundle)
    assert uploaded.status_code == 200, uploaded.text
    data = uploaded.json()
    assert data["has_bundle"] is True
    assert data["bundle_file_count"] == 4
    assert data["bundle_size_bytes"] > 0
    assert len(data["bundle_sha256"]) == 64
    assert data["bundle_uploaded_by"] == "admin@alpha.test"
    assert data["bundle_uploaded_at"]
    assert data["embed_url"] == ""
    assert data["bundle_status"] == "pending"
    assert data["bundle_approved_by"] == ""
    assert data["bundle_scan_summary"]["status"] == "passed"

    # Pending bundles cannot launch, download or appear to members until a second admin approves.
    assert client.post(launch_url, headers=alpha_viewer).status_code == 409
    assert client.get(download_url, headers=alpha_analyst).status_code == 409
    assert client.get("/api/v1/org/apps", headers=alpha_viewer).json()["total"] == 0
    assert client.get("/api/v1/org/apps", headers=alpha_analyst).json()["total"] == 0
    assert client.get("/api/v1/org/apps", headers=alpha_admin).json()["total"] == 1

    approve_url = f"{bundle_url}/approve"
    reject_url = f"{bundle_url}/reject"
    assert client.post(approve_url, headers=alpha_admin).status_code == 403
    assert client.post(reject_url, headers=alpha_admin, json={"note": "self"}).status_code == 403
    assert client.post(approve_url, headers=alpha_analyst).status_code == 403
    assert client.post(approve_url, headers=alpha_viewer).status_code == 403
    assert client.post(approve_url, headers=beta_admin).status_code == 404
    approved = client.post(approve_url, headers=alpha_admin2)
    assert approved.status_code == 200, approved.text
    approved_body = approved.json()
    assert approved_body["bundle_status"] == "approved"
    assert approved_body["bundle_approved_by"] == "admin2@alpha.test"
    assert approved_body["bundle_approved_at"]
    assert client.post(approve_url, headers=alpha_admin2).status_code == 409
    assert client.get("/api/v1/org/apps", headers=alpha_viewer).json()["total"] == 1

    assert client.post(launch_url, headers=beta_admin).status_code == 404
    launched = client.post(launch_url, headers=alpha_viewer)
    assert launched.status_code == 200, launched.text
    launched_body = launched.json()
    assert launched_body["mode"] == "bundle"
    assert "/api/v1/portal-apps/" in launched_body["url"]
    assert launched_body["expires_in_seconds"] == 600
    static_path = urlsplit(launched_body["url"]).path
    token = static_path.rstrip("/").split("/")[-1]

    index = client.get(static_path)
    assert index.status_code == 200, index.text
    assert b"Alpha App" in index.content
    csp = index.headers["content-security-policy"]
    assert "sandbox" in csp
    assert "allow-same-origin" not in csp
    assert "frame-ancestors" in csp
    assert "http://testserver" in csp
    assert "http://localhost:5173" in csp
    assert index.headers.get("x-frame-options") != "DENY"
    assert index.headers["x-content-type-options"] == "nosniff"
    assert index.headers["cache-control"] == "private, no-store"

    script = client.get(f"/api/v1/portal-apps/{token}/app.js")
    assert script.status_code == 200
    assert script.headers["content-type"].startswith("text/javascript")
    assert b"console.log" in script.content

    # Client-side route falls back to index.html, missing assets stay 404.
    assert client.get(f"/api/v1/portal-apps/{token}/dashboard").status_code == 200
    assert client.get(f"/api/v1/portal-apps/{token}/missing.js").status_code == 404
    assert client.get("/api/v1/portal-apps/not-a-token/").status_code == 404
    tampered = token[:-3] + ("aaa" if not token.endswith("aaa") else "bbb")
    assert client.get(f"/api/v1/portal-apps/{tampered}/").status_code == 404

    # Bank-branded release download.
    downloaded = client.get(download_url, headers=alpha_analyst)
    assert downloaded.status_code == 200, downloaded.text
    assert downloaded.headers["content-type"].startswith("application/zip")
    assert 'filename="alpha-bank-mobile-app.zip"' in downloaded.headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(downloaded.content)) as archive:
        names = set(archive.namelist())
        assert {"index.html", "app.js", "style.css", "logo.svg"} <= names
        assert "defaultbank-release.json" in names
        manifest = json.loads(archive.read("defaultbank-release.json"))
    assert manifest["organization_name"] == "Alpha Bank"
    assert manifest["organization_slug"] == org_a["slug"]
    assert manifest["app_name"] == "Mobile App"
    assert manifest["bundle_sha256"] == data["bundle_sha256"]
    assert manifest["packaged_by"] == "DEFAULT BANK"
    assert client.get(download_url, headers=alpha_viewer).status_code == 403
    assert client.get(download_url, headers=beta_admin).status_code == 404

    # A new upload replaces the old files and changes the checksum.
    replacement = _zip({"index.html": b"<h1>Version 2</h1>", "app.js": b"console.log('v2');"})
    replaced = client.post(
        bundle_url, headers={**alpha_admin, **zip_headers}, content=replacement
    )
    assert replaced.status_code == 200, replaced.text
    assert replaced.json()["bundle_file_count"] == 2
    assert replaced.json()["bundle_sha256"] != data["bundle_sha256"]
    assert replaced.json()["bundle_status"] == "pending"
    assert replaced.json()["bundle_approved_by"] == ""
    # The old launch link stops working until the replacement is approved again.
    assert client.get(static_path).status_code == 404
    assert client.get(f"/api/v1/portal-apps/{token}/style.css").status_code == 404
    assert client.post(launch_url, headers=alpha_admin).status_code == 409
    assert client.get(download_url, headers=alpha_analyst).status_code == 409
    assert client.get("/api/v1/org/apps", headers=alpha_viewer).json()["total"] == 0
    reapproved = client.post(approve_url, headers=alpha_admin2)
    assert reapproved.status_code == 200, reapproved.text
    assert reapproved.json()["bundle_status"] == "approved"
    assert b"Version 2" in client.get(static_path).content

    # Disabled apps cannot launch or be fetched from the static route.
    assert (
        client.patch(
            f"/api/v1/org/apps/{app_id}", headers=alpha_admin, json={"is_active": False}
        ).status_code
        == 200
    )
    assert client.post(launch_url, headers=alpha_admin).status_code == 409
    assert client.get(static_path).status_code == 404
    assert (
        client.patch(
            f"/api/v1/org/apps/{app_id}", headers=alpha_admin, json={"is_active": True}
        ).status_code
        == 200
    )

    # Removing the bundle clears the checksum and makes old launch links fail.
    removed = client.delete(bundle_url, headers=alpha_admin)
    assert removed.status_code == 200, removed.text
    assert removed.json()["has_bundle"] is False
    assert removed.json()["bundle_sha256"] == ""
    assert removed.json()["bundle_status"] == ""
    assert removed.json()["bundle_approved_by"] == ""
    assert client.get(static_path).status_code == 404
    assert client.get(download_url, headers=alpha_admin).status_code == 404

    # Deleting an app also removes its stored files.
    stored = client.post(bundle_url, headers={**alpha_admin, **zip_headers}, content=bundle)
    assert stored.status_code == 200
    assert client.delete(f"/api/v1/org/apps/{app_id}", headers=alpha_admin).status_code == 204
    assert client.get(static_path).status_code == 404

    audit = client.get("/api/v1/audit?page_size=100", headers=admin_headers).json()["items"]
    actions = {item["action"] for item in audit}
    assert {
        "org.app.bundle_uploaded",
        "org.app.bundle_approved",
        "org.app.downloaded",
        "org.app.bundle_deleted",
    } <= actions


def test_app_bundle_rejects_unsafe_archives(client, admin_headers):
    _, alpha_admin = _make_org(client, admin_headers, "Alpha Bank", "alpha")
    created = client.post(
        "/api/v1/org/apps", headers=alpha_admin, json={"name": "Mobile App"}
    )
    assert created.status_code == 201
    app_id = created.json()["id"]
    bundle_url = f"/api/v1/org/apps/{app_id}/bundle"
    headers = {**alpha_admin, "Content-Type": "application/zip"}

    bad_payloads = {
        "empty": b"",
        "not zip": b"this is not a zip file",
        "bad header": b"PK\x03\x04broken",
        "no index": _zip({"app.js": b"console.log('x')"}),
        "traversal": _zip({"index.html": b"ok", "../evil.txt": b"x"}),
        "absolute path": _zip({"index.html": b"ok", "/evil.txt": b"x"}),
        "hidden file": _zip({"index.html": b"ok", ".env": b"secret"}),
        "server code": _zip({"index.html": b"ok", "shell.php": b"<?php echo 1;"}),
        "executable": _zip({"index.html": b"ok", "run.exe": b"MZ"}),
        "nul in text": _zip({"index.html": b"ok\x00bad"}),
        "manifest name": _zip({"index.html": b"ok", "defaultbank-release.json": b"{}"}),
        "symlink": _zip({"index.html": b"ok"}, symlink="link.txt"),
        "duplicate": _zip({"index.html": b"ok", "APP.JS": b"1", "app.js": b"2"}),
    }
    for label, payload in bad_payloads.items():
        response = client.post(bundle_url, headers=headers, content=payload)
        assert response.status_code == 422, (label, response.status_code, response.text)

    still_empty = client.get("/api/v1/org/apps", headers=alpha_admin).json()["items"][0]
    assert still_empty["has_bundle"] is False

    from app.services.org_app_bundles import read_bundle_file

    assert read_bundle_file(app_id, "../anything") is None
    assert read_bundle_file(app_id, "/etc/passwd") is None


def test_bundle_upload_limits(app_env, monkeypatch):
    monkeypatch.setenv("APP_BUNDLE_MAX_BYTES", "1024")
    monkeypatch.setenv("APP_BUNDLE_MAX_UNCOMPRESSED_BYTES", "1000")
    from fastapi.testclient import TestClient

    from app.core.config import get_settings
    from app.core.database import reset_engine
    from app.core.rate_limit import limiter
    from app.main import create_app

    get_settings.cache_clear()
    reset_engine()
    limiter.reset()
    with TestClient(create_app()) as client:
        admin = auth_headers(client)
        _, org_admin = _make_org(client, admin, "Alpha Bank", "alpha")
        created = client.post("/api/v1/org/apps", headers=org_admin, json={"name": "Mobile App"})
        assert created.status_code == 201
        bundle_url = f"/api/v1/org/apps/{created.json()['id']}/bundle"
        headers = {**org_admin, "Content-Type": "application/zip"}

        too_big_file = client.post(
            bundle_url, headers=headers, content=b"x" * 2048
        )
        assert too_big_file.status_code == 413

        # Compresses to a few bytes, but expands above the uncompressed limit.
        bomb = _zip({"index.html": b"<html>" + b"a" * 5000})
        too_big_uncompressed = client.post(bundle_url, headers=headers, content=bomb)
        assert too_big_uncompressed.status_code == 422
        assert "too large" in too_big_uncompressed.json()["detail"].lower()
