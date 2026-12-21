"""Event pipeline, validation, detection and risk scoring tests."""
from __future__ import annotations

from tests.helpers import auth_headers, ingest, make_user


def test_failed_login_burst_detection_and_incident(client, admin_headers):
    results = []
    for index in range(5):
        results.append(
            ingest(
                client,
                admin_headers,
                category="login_failure",
                entity_id="user:acct-1",
                title=f"Failed login {index}",
                metadata={"email": "acct1@example.test", "reason": "bad_password"},
            )
        )
    assert results[0]["event"]["risk_score"] == 0
    last = results[-1]
    assert last["event"]["rule_id"] == "ID-001"
    assert last["event"]["risk_score"] >= 70
    assert last["assessment"]["level"] in ("high", "critical")
    assert last["assessment"]["factors"][0]["rule_id"] == "ID-001"
    assert last["incident"] is not None
    assert last["incident"]["classification"] == "account_compromise"
    assert last["incident"]["recommendations"]

    listing = client.get("/api/v1/events?module=identity&severity=high", headers=admin_headers)
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] >= 1
    assert any(item["entity_id"] == "user:acct-1" for item in body["items"])
    assert body["items"][0]["is_synthetic"] is True


def test_event_validation_rules(client, admin_headers):
    bad_module = client.post(
        "/api/v1/events/ingest",
        headers=admin_headers,
        json={"source_module": "unknown", "category": "login_failure", "entity_id": "user:x"},
    )
    assert bad_module.status_code == 422
    bad_category = client.post(
        "/api/v1/events/ingest",
        headers=admin_headers,
        json={"source_module": "identity", "category": "transaction", "entity_id": "user:x"},
    )
    assert bad_category.status_code == 422
    huge = client.post(
        "/api/v1/events/ingest",
        headers=admin_headers,
        json={
            "source_module": "identity",
            "category": "login_failure",
            "entity_id": "user:x",
            "metadata": {"blob": "x" * 20000},
        },
    )
    assert huge.status_code == 422
    bad_entity = client.post(
        "/api/v1/events/ingest",
        headers=admin_headers,
        json={"source_module": "identity", "category": "login_failure", "entity_id": "user x;drop"},
    )
    assert bad_entity.status_code == 422


def test_event_search_filters_and_detail(client, admin_headers):
    created = ingest(
        client,
        admin_headers,
        source_module="api_security",
        category="api_probe",
        entity_id="ip:203.0.113.9",
        title="Probe on /etc/passwd",
        metadata={"path": "/../../etc/passwd"},
    )
    event_id = created["event"]["id"]
    assert created["event"]["rule_id"] == "AP-004"
    detail = client.get(f"/api/v1/events/{event_id}", headers=admin_headers)
    assert detail.status_code == 200
    assert detail.json()["assessment"]["rule_ids"] == ["AP-004"]
    search = client.get("/api/v1/events?q=passwd&module=api_security", headers=admin_headers)
    assert search.status_code == 200
    assert search.json()["total"] == 1
    none_found = client.get("/api/v1/events?q=does-not-exist", headers=admin_headers)
    assert none_found.json()["total"] == 0


def test_transaction_and_identity_rules_and_status_update(client, admin_headers):
    make_user(client, admin_headers, "analyst@test.local", "analyst")
    analyst = auth_headers(client, "analyst@test.local", "UserPass!12345")
    first = client.post(
        "/api/v1/transactions/simulate",
        headers=analyst,
        json={"entity_id": "acct-77", "amount": 600000, "beneficiary_is_new": True, "beneficiary_id": "ben-1", "local_hour": 2},
    )
    assert first.status_code == 201, first.text
    body = first.json()
    assert body["event"]["is_synthetic"] is True
    assert body["event"]["risk_score"] >= 70
    rule_ids = body["assessment"]["rule_ids"]
    assert "TX-001" in rule_ids and "TX-003" in rule_ids
    assert body["incident"] is not None
    second = client.post(
        "/api/v1/transactions/simulate",
        headers=analyst,
        json={"entity_id": "acct-77", "amount": 500000, "beneficiary_is_new": True, "beneficiary_id": "ben-1", "local_hour": 2},
    )
    assert second.status_code == 201
    assert "TX-006" in second.json()["assessment"]["rule_ids"]
    event_id = second.json()["event"]["id"]
    patched = client.patch(
        f"/api/v1/events/{event_id}/status", headers=analyst, json={"investigation_status": "investigating"}
    )
    assert patched.status_code == 200
    assert patched.json()["investigation_status"] == "investigating"
    assert client.patch(f"/api/v1/events/{event_id}/status", headers=admin_headers, json={"investigation_status": "bogus"}).status_code == 422


def test_module_summary_and_dashboard(client, admin_headers):
    ingest(
        client,
        admin_headers,
        source_module="endpoint",
        category="process_start",
        entity_id="device:9",
        metadata={"process_name": "mimikatz.exe", "command_line": "sekurlsa::logonpasswords", "signed": False},
    )
    summary = client.get("/api/v1/modules/endpoint/summary", headers=admin_headers)
    assert summary.status_code == 200
    data = summary.json()
    assert data["total"] == 1
    assert data["by_severity"]
    assert data["top_rules"][0]["rule_id"] == "EP-001"
    overview = client.get("/api/v1/dashboard/overview", headers=admin_headers)
    assert overview.status_code == 200
    ov = overview.json()
    assert ov["total_events"] >= 1
    assert ov["synthetic_events"] >= 1
    assert ov["open_incidents"] >= 1
    assert len(ov["timeline"]) == 24
    assert client.get("/api/v1/modules/nope/summary", headers=admin_headers).status_code == 404
