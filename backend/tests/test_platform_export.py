"""Outbound SIEM export tests: CEF, JSON Lines, roles, audit and syslog."""
from __future__ import annotations

import json
import socket

from tests.helpers import USER_PASSWORD, auth_headers, ingest, make_user


def _make_event(client, **overrides):
    from app.core.database import get_session_factory
    from app.models import SecurityEvent

    values = dict(
        source_module="identity",
        category="login_failure",
        severity="high",
        entity_id="user:cef-1",
        title="Suspicious | login = test\nsecond line",
        description="line1\nline2 = x \\ y | z",
        risk_score=83.5,
        confidence=0.9,
        investigation_status="new",
        is_synthetic=True,
        metadata_={"reason": "test"},
        rule_id="ID-001",
        created_by="test",
    )
    values.update(overrides)
    db = get_session_factory()()
    try:
        event = SecurityEvent(**values)
        db.add(event)
        db.commit()
        db.refresh(event)
        return event
    finally:
        db.close()


def test_cef_escaping_and_format(client):
    from app.services.export import escape_cef_extension, escape_cef_header, event_to_cef

    assert escape_cef_header("a|b=c\\d\ne\rf") == "a\\|b\\=c\\\\d\\ne\\rf"
    assert escape_cef_extension("a=b\\c\nd") == "a\\=b\\\\c\\nd"
    assert escape_cef_header(None) == ""

    event = _make_event(client)
    line = event_to_cef(event)
    assert "\n" not in line
    assert line.startswith(
        "CEF:0|DEFAULT BANK|DEFAULT BANK Security Platform|1.0.0|ID-001|"
        "Suspicious \\| login \\= test\\nsecond line|7|"
    )
    assert " entity_id=user:cef-1 " in line
    assert " module=identity " in line
    assert " risk_score=83.50 " in line
    assert " is_synthetic=true " in line
    assert " msg=line1\\nline2 \\= x \\\\ y | z" in line

    fallback = _make_event(
        client,
        rule_id=None,
        category="mfa_event",
        severity="low",
        is_synthetic=False,
        title="MFA enabled",
    )
    fallback_line = event_to_cef(fallback)
    assert fallback_line.startswith(
        "CEF:0|DEFAULT BANK|DEFAULT BANK Security Platform|1.0.0|mfa_event|MFA enabled|3|"
    )
    assert " is_synthetic=false " in fallback_line


def test_jsonl_format(client):
    from app.services.export import event_to_jsonl

    event = _make_event(client)
    line = event_to_jsonl(event)
    assert "\n" not in line
    record = json.loads(line)
    for key in (
        "timestamp",
        "received_at",
        "event_id",
        "module",
        "category",
        "severity",
        "rule_id",
        "title",
        "description",
        "entity_id",
        "risk_score",
        "confidence",
        "investigation_status",
        "is_synthetic",
        "metadata",
    ):
        assert key in record
    assert record["event_id"] == event.id
    assert record["is_synthetic"] is True


def test_export_endpoint_roles_filters_and_audit(client, admin_headers):
    ingest(client, admin_headers, entity_id="user:export-1", is_synthetic=True)
    ingest(
        client,
        admin_headers,
        source_module="transaction",
        category="transaction",
        entity_id="user:export-2",
        severity="critical",
        is_synthetic=True,
    )
    make_user(client, admin_headers, "viewer@test.local", "viewer")
    make_user(client, admin_headers, "analyst@test.local", "analyst")
    make_user(client, admin_headers, "auditor@test.local", "auditor")
    viewer = auth_headers(client, "viewer@test.local", USER_PASSWORD)
    analyst = auth_headers(client, "analyst@test.local", USER_PASSWORD)
    auditor = auth_headers(client, "auditor@test.local", USER_PASSWORD)

    assert client.get("/api/v1/export/events", headers=viewer).status_code == 403
    assert client.get("/api/v1/export/events", headers=analyst).status_code == 403

    default = client.get("/api/v1/export/events", headers=auditor)
    assert default.status_code == 200
    assert "attachment" in default.headers["content-disposition"]
    lines = [line for line in default.text.splitlines() if line.strip()]
    assert lines
    first = json.loads(lines[0])
    assert {"event_id", "entity_id", "module", "risk_score", "is_synthetic"} <= first.keys()

    cef = client.get("/api/v1/export/events?format=cef&limit=5", headers=admin_headers)
    assert cef.status_code == 200
    cef_lines = [line for line in cef.text.splitlines() if line.strip()]
    assert 1 <= len(cef_lines) <= 5
    assert all(line.startswith("CEF:0|DEFAULT BANK|") for line in cef_lines)
    assert int(cef.headers["x-export-rows"]) == len(cef_lines)

    filtered = client.get("/api/v1/export/events?module=transaction&min_risk=0", headers=admin_headers)
    assert filtered.status_code == 200
    filtered_lines = [line for line in filtered.text.splitlines() if line.strip()]
    assert filtered_lines
    assert all(json.loads(line)["module"] == "transaction" for line in filtered_lines)

    assert client.get("/api/v1/export/events?limit=1001", headers=admin_headers).status_code == 422
    assert client.get("/api/v1/export/events?limit=0", headers=admin_headers).status_code == 422
    assert client.get("/api/v1/export/events?module=nope", headers=admin_headers).status_code == 422
    assert client.get("/api/v1/export/events?format=xml", headers=admin_headers).status_code == 422

    audit = client.get("/api/v1/audit?action=export.events&page_size=100", headers=admin_headers)
    assert audit.status_code == 200
    assert audit.json()["total"] >= 3
    entry = audit.json()["items"][0]
    assert entry["actor"] == "admin@test.local"
    assert {"format", "rows", "limit", "module", "min_risk", "forward", "syslog"} <= entry["details"].keys()


def test_syslog_disabled_by_default(client, admin_headers, monkeypatch):
    monkeypatch.delenv("SYSLOG_HOST", raising=False)
    from app.core.config import get_settings
    from app.services.export import forward_cef_lines, syslog_configured

    get_settings.cache_clear()
    assert syslog_configured() is False
    result = forward_cef_lines(["CEF:0|DEFAULT BANK|DEFAULT BANK Security Platform|1.0.0|x|y|3|"])
    assert result == {"configured": False, "sent": 0, "host": "", "port": 514}

    ingest(client, admin_headers, entity_id="user:syslog-1")
    not_configured = client.get(
        "/api/v1/export/events?format=cef&forward=true", headers=admin_headers
    )
    assert not_configured.status_code == 409
    wrong_format = client.get(
        "/api/v1/export/events?format=jsonl&forward=true", headers=admin_headers
    )
    assert wrong_format.status_code == 400


def test_syslog_forwarding_sends_cef_over_udp(client, admin_headers, monkeypatch):
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(3.0)
    host, port = receiver.getsockname()
    try:
        monkeypatch.setenv("SYSLOG_HOST", host)
        monkeypatch.setenv("SYSLOG_PORT", str(port))
        from app.core.config import get_settings
        from app.services.export import forward_cef_lines

        get_settings.cache_clear()
        sent = forward_cef_lines(["CEF:0|DEFAULT BANK|DEFAULT BANK Security Platform|1.0.0|ID-001|Test|5| entity_id=user:udp"])
        assert sent == {"configured": True, "sent": 1, "host": host, "port": port}
        data, _ = receiver.recvfrom(65535)
        assert data.decode("utf-8").startswith("<134>CEF:0|DEFAULT BANK|")

        ingest(client, admin_headers, entity_id="user:syslog-udp")
        response = client.get(
            "/api/v1/export/events?format=cef&forward=true&limit=10", headers=admin_headers
        )
        assert response.status_code == 200, response.text
        assert int(response.headers["x-syslog-forwarded"]) >= 1
        data, _ = receiver.recvfrom(65535)
        payload = data.decode("utf-8")
        assert payload.startswith("<134>CEF:0|DEFAULT BANK|")
        assert "entity_id=" in payload
    finally:
        receiver.close()
