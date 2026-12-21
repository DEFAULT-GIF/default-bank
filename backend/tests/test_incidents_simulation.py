"""Incident workflow, action approvals and simulation scenario tests."""
from __future__ import annotations

from tests.helpers import USER_PASSWORD, auth_headers, make_user


def test_incident_workflow_with_four_eyes_approval(client, admin_headers):
    make_user(client, admin_headers, "analyst@test.local", "analyst")
    analyst = auth_headers(client, "analyst@test.local", USER_PASSWORD)

    created = client.post(
        "/api/v1/incidents",
        headers=analyst,
        json={
            "title": "Manual test incident",
            "description": "Created by the test suite",
            "severity": "high",
            "classification": "account_compromise",
            "entity_id": "user:acct-9",
        },
    )
    assert created.status_code == 201, created.text
    incident = created.json()
    incident_id = incident["id"]
    assert incident["incident_number"].startswith("INC-")
    assert incident["status"] == "open"

    request = client.post(
        f"/api/v1/incidents/{incident_id}/actions",
        headers=analyst,
        json={"action_type": "reset_credentials", "description": "Force password reset after verification"},
    )
    assert request.status_code == 201, request.text
    action_id = request.json()["action"]["id"]
    assert request.json()["action"]["status"] == "pending_approval"

    self_approve = client.post(
        f"/api/v1/incidents/{incident_id}/actions/{action_id}/decision",
        headers=analyst,
        json={"approve": True, "note": "analyst cannot approve"},
    )
    assert self_approve.status_code == 403

    premature = client.post(f"/api/v1/incidents/{incident_id}/actions/{action_id}/execute", headers=admin_headers)
    assert premature.status_code == 409

    approve = client.post(
        f"/api/v1/incidents/{incident_id}/actions/{action_id}/decision",
        headers=admin_headers,
        json={"approve": True, "note": "verified with the account holder"},
    )
    assert approve.status_code == 200, approve.text

    executed = client.post(f"/api/v1/incidents/{incident_id}/actions/{action_id}/execute", headers=admin_headers)
    assert executed.status_code == 200, executed.text
    assert executed.json()["status"] == "executed"
    assert "Simulation only" in executed.json()["note"]

    updated = client.patch(
        f"/api/v1/incidents/{incident_id}",
        headers=analyst,
        json={"status": "investigating", "assigned_to": "analyst@test.local"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "investigating"
    assert updated.json()["assigned_to"] == "analyst@test.local"
    bad_assignee = client.patch(
        f"/api/v1/incidents/{incident_id}", headers=analyst, json={"assigned_to": "nobody@test.local"}
    )
    assert bad_assignee.status_code == 422
    closed = client.patch(f"/api/v1/incidents/{incident_id}", headers=analyst, json={"status": "closed"})
    assert closed.json()["status"] == "closed"
    assert closed.json()["closed_at"] is not None

    detail = client.get(f"/api/v1/incidents/{incident_id}", headers=analyst)
    assert detail.status_code == 200
    assert detail.json()["actions"][0]["status"] == "executed"
    listing = client.get("/api/v1/incidents?status=closed", headers=analyst)
    assert listing.status_code == 200
    assert any(item["id"] == incident_id for item in listing.json()["items"])


def test_admin_cannot_approve_own_action(client, admin_headers):
    created = client.post(
        "/api/v1/incidents",
        headers=admin_headers,
        json={"title": "Own approval test", "severity": "medium"},
    )
    incident_id = created.json()["id"]
    request = client.post(
        f"/api/v1/incidents/{incident_id}/actions",
        headers=admin_headers,
        json={"action_type": "notify_customer", "description": "Call the customer"},
    )
    action_id = request.json()["action"]["id"]
    decision = client.post(
        f"/api/v1/incidents/{incident_id}/actions/{action_id}/decision",
        headers=admin_headers,
        json={"approve": True, "note": "self approval attempt"},
    )
    assert decision.status_code == 403


def test_all_scenarios_produce_detections(client, admin_headers):
    catalog = client.get("/api/v1/simulation/scenarios", headers=admin_headers)
    assert catalog.status_code == 200
    scenarios = catalog.json()["items"]
    assert len(scenarios) >= 9
    names = {item["name"] for item in scenarios}
    assert {"suspicious_login", "transaction_drain", "phishing_brand", "correlated_campaign"} <= names

    results = {}
    for index, name in enumerate(sorted(names)):
        run = client.post(
            "/api/v1/simulation/run",
            headers=admin_headers,
            json={"scenario": name, "entity_id": f"t{index}"},
        )
        assert run.status_code == 200, run.text
        body = run.json()
        results[name] = body
        assert body["ingested"] > 0
        assert body["flagged"] >= 1, f"{name} produced no flagged event"
        assert all(item["is_synthetic"] for item in body["events"])

    drain = results["transaction_drain"]
    assert drain["max_risk_score"] >= 85
    assert drain["incidents"], "rapid drain must open an incident"
    login = results["suspicious_login"]
    assert login["max_risk_score"] >= 70
    assert login["incidents"]
    campaign = results["correlated_campaign"]
    assert campaign["correlated_events"], "cross-module campaign must create a correlation event"
    assert campaign["incidents"]

    correlation_events = client.get("/api/v1/events?category=correlation", headers=admin_headers)
    assert correlation_events.status_code == 200
    assert correlation_events.json()["total"] >= 1
    correlation = correlation_events.json()["items"][0]
    assert correlation["rule_id"] == "INTL-CORR"
    assert len(correlation["metadata"]["modules"]) >= 2

    timeline = client.get("/api/v1/intelligence/entities/acct:t4/timeline", headers=admin_headers)
    assert timeline.status_code == 200

    unknown = client.post("/api/v1/simulation/run", headers=admin_headers, json={"scenario": "nope"})
    assert unknown.status_code == 404


def test_indicator_management_and_network_match(client, admin_headers):
    created = client.post(
        "/api/v1/intelligence/indicators",
        headers=admin_headers,
        json={
            "indicator_type": "ip",
            "value": "198.51.100.200",
            "source": "unit-test",
            "confidence": 0.9,
            "description": "Simulated command-and-control address",
            "tags": ["c2", "simulation"],
        },
    )
    assert created.status_code == 201, created.text
    indicator = created.json()
    duplicate = client.post(
        "/api/v1/intelligence/indicators",
        headers=admin_headers,
        json={"indicator_type": "ip", "value": "198.51.100.200"},
    )
    assert duplicate.status_code == 409

    from tests.helpers import ingest

    result = ingest(
        client,
        admin_headers,
        source_module="network",
        category="connection",
        entity_id="host:sim-2",
        metadata={"dst_ip": "198.51.100.200", "dst_port": 443, "external": True},
    )
    assert result["event"]["rule_id"] == "NW-003"
    assert result["event"]["risk_score"] >= 80
    assert result["incident"] is not None
    assert result["incident"]["classification"] == "network_anomaly"

    listing = client.get("/api/v1/intelligence/indicators?q=198.51.100.200", headers=admin_headers)
    assert listing.json()["total"] == 1
    retired = client.delete(f"/api/v1/intelligence/indicators/{indicator['id']}", headers=admin_headers)
    assert retired.status_code == 200
    assert retired.json()["status"] == "retired"
