"""Risk engine configuration, feedback metrics and audit chain tests."""
from __future__ import annotations

from tests.helpers import USER_PASSWORD, auth_headers, ingest, make_user


def test_rule_weights_change_risk_and_are_audited(client, admin_headers):
    first = ingest(
        client,
        admin_headers,
        category="login_failure",
        entity_id="user:weights-1",
        metadata={"reason": "bad_password"},
    )
    for _ in range(4):
        last = ingest(
            client,
            admin_headers,
            category="login_failure",
            entity_id="user:weights-1",
            metadata={"reason": "bad_password"},
        )
    assert last["event"]["risk_score"] >= 70
    baseline = last["event"]["risk_score"]

    rules = client.get("/api/v1/risk/rules", headers=admin_headers)
    assert rules.status_code == 200
    assert any(item["rule_id"] == "ID-001" for item in rules.json()["items"])

    disabled = client.patch("/api/v1/risk/rules/ID-001", headers=admin_headers, json={"enabled": False})
    assert disabled.status_code == 200
    after_disable = ingest(
        client,
        admin_headers,
        category="login_failure",
        entity_id="user:weights-1",
        metadata={"reason": "bad_password"},
    )
    assert after_disable["event"]["risk_score"] == 0

    halved = client.patch("/api/v1/risk/rules/ID-001", headers=admin_headers, json={"enabled": True, "weight": 0.5})
    assert halved.status_code == 200
    after_weight = ingest(
        client,
        admin_headers,
        category="login_failure",
        entity_id="user:weights-1",
        metadata={"reason": "bad_password"},
    )
    assert 0 < after_weight["event"]["risk_score"] < baseline
    assert client.patch("/api/v1/risk/rules/NOPE-1", headers=admin_headers, json={"weight": 1}).status_code == 404
    overview = client.get("/api/v1/risk/overview", headers=admin_headers)
    assert overview.status_code == 200
    assert overview.json()["rule_count"] >= 37


def test_feedback_metrics(client, admin_headers):
    make_user(client, admin_headers, "analyst@test.local", "analyst")
    analyst = auth_headers(client, "analyst@test.local", USER_PASSWORD)
    for _ in range(5):
        result = ingest(
            client,
            analyst,
            category="login_failure",
            entity_id="user:feedback-1",
            metadata={"reason": "bad_password"},
        )
    assessment_id = result["assessment"]["id"]
    feedback = client.post(
        f"/api/v1/risk/assessments/{assessment_id}/feedback",
        headers=analyst,
        json={"is_false_positive": True, "note": "Synthetic test label"},
    )
    assert feedback.status_code == 200
    assert feedback.json()["is_false_positive"] is True
    metrics = client.get("/api/v1/risk/metrics", headers=analyst).json()["metrics"]
    assert metrics["labeled_assessments"] >= 1
    assert metrics["false_positives_reported"] >= 1
    assert metrics["false_positive_rate"] == 1.0


def test_audit_chain_valid_and_tamper_evident(client, admin_headers):
    ingest(client, admin_headers, entity_id="user:audit-1", metadata={"reason": "test"})
    verify = client.get("/api/v1/audit/verify", headers=admin_headers)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True
    assert verify.json()["entries"] >= 2

    listing = client.get("/api/v1/audit?page_size=100", headers=admin_headers)
    assert listing.status_code == 200
    items = listing.json()["items"]
    assert all(item["entry_hash"] and item["prev_hash"] for item in items)
    actions = {item["action"] for item in items}
    assert "auth.login_success" in actions

    export_csv = client.get("/api/v1/audit/export?format=csv", headers=admin_headers)
    assert export_csv.status_code == 200
    assert "entry_hash" in export_csv.text
    export_json = client.get("/api/v1/audit/export?format=json", headers=admin_headers)
    assert export_json.status_code == 200
    assert export_json.json()["rows"]

    from app.core.database import get_session_factory
    from app.models import AuditLog

    db = get_session_factory()()
    try:
        row = db.get(AuditLog, 1)
        row.actor = "attacker@example.test"
        db.commit()
    finally:
        db.close()
    tampered = client.get("/api/v1/audit/verify", headers=admin_headers)
    assert tampered.status_code == 200
    assert tampered.json()["valid"] is False
    assert tampered.json()["broken_at"] == 1
