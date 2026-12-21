"""Integrity monitoring and recovery readiness tests."""
from __future__ import annotations

from tests.helpers import auth_headers, make_user


def test_integrity_baseline_check_and_tamper_detection(client, admin_headers, app_env):
    baseline = client.post(
        "/api/v1/integrity/baselines", headers=admin_headers, json={"paths": ["config.txt"]}
    )
    assert baseline.status_code == 200, baseline.text
    first_hash = baseline.json()["items"][0]["sha256"]

    clean = client.post("/api/v1/integrity/check", headers=admin_headers, json={"paths": ["config.txt"]})
    assert clean.status_code == 200
    assert clean.json()["checked"] == 1
    assert clean.json()["changed"] == 0

    (app_env / "watch" / "config.txt").write_text("setting=changed-by-attacker\n", encoding="utf-8")
    dirty = client.post("/api/v1/integrity/check", headers=admin_headers, json={"paths": ["config.txt"]})
    assert dirty.status_code == 200
    body = dirty.json()
    assert body["changed"] == 1
    assert body["findings"][0]["status"] == "modified"
    assert body["findings"][0]["expected"] == first_hash

    events = client.get("/api/v1/events?module=integrity&category=file_change", headers=admin_headers)
    assert events.status_code == 200
    assert events.json()["total"] == 1
    event = events.json()["items"][0]
    assert event["rule_id"] == "IN-002"
    assert event["risk_score"] >= 60
    status = client.get("/api/v1/integrity/status", headers=admin_headers)
    assert status.json()["baseline_count"] == 1
    report = client.get("/api/v1/integrity/dependency-report", headers=admin_headers)
    assert report.status_code == 200
    assert "available" in report.json()


def test_integrity_path_traversal_blocked(client, admin_headers):
    response = client.post(
        "/api/v1/integrity/baselines", headers=admin_headers, json={"paths": ["../outside.txt"]}
    )
    assert response.status_code == 400
    missing = client.post(
        "/api/v1/integrity/baselines", headers=admin_headers, json={"paths": ["does-not-exist.txt"]}
    )
    assert missing.status_code == 400


def test_integrity_requires_admin_for_baseline(client, admin_headers):
    make_user(client, admin_headers, "analyst@test.local", "analyst")
    analyst = auth_headers(client, "analyst@test.local", "UserPass!12345")
    denied = client.post("/api/v1/integrity/baselines", headers=analyst, json={"paths": ["config.txt"]})
    assert denied.status_code == 403
    allowed = client.post("/api/v1/integrity/check", headers=analyst, json={"paths": ["config.txt"]})
    assert allowed.status_code == 200


def test_backup_restore_test_and_recovery_status(client, admin_headers, app_env):
    backup = client.post(
        "/api/v1/recovery/backups", headers=admin_headers, json={"label": "unit-test", "notes": "pytest"}
    )
    assert backup.status_code == 201, backup.text
    record = backup.json()
    assert record["status"] == "completed"
    assert record["size_bytes"] > 0
    backup_path = app_env / "backups" / record["filename"]
    assert backup_path.is_file()

    restore = client.post(f"/api/v1/recovery/backups/{record['id']}/restore-test", headers=admin_headers)
    assert restore.status_code == 200, restore.text
    assert restore.json()["restore_result"].startswith("Restore test passed")

    dr = client.post(
        "/api/v1/recovery/dr-tests",
        headers=admin_headers,
        json={"test_name": "Restore latest backup to isolated copy", "result": "passed", "rto_minutes": 12},
    )
    assert dr.status_code == 201
    status = client.get("/api/v1/recovery/status", headers=admin_headers)
    assert status.status_code == 200
    body = status.json()
    assert body["backup_health"] == "healthy"
    assert body["last_restore_test"]["result"].startswith("Restore test passed")
    assert body["dr_tests_passed"] == 1
    assert body["health"]["database"] == "sqlite"
    assert body["health"]["status"] == "ok"
    assert client.post(f"/api/v1/recovery/backups/{record['id']}/restore-test", headers=admin_headers).status_code == 200


def test_backup_requires_admin(client, admin_headers):
    make_user(client, admin_headers, "viewer@test.local", "viewer")
    viewer = auth_headers(client, "viewer@test.local", "UserPass!12345")
    assert client.post("/api/v1/recovery/backups", headers=viewer, json={"label": "x"}).status_code == 403
    assert client.post("/api/v1/recovery/backups/nope/restore-test", headers=admin_headers).status_code == 404
