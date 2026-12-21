"""Phishing module and offline URL analysis tests."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from app.modules.phishing.service import analyze_url

REPO_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_DIR / "simulation" / "runner"))


def test_benign_protected_url_scores_zero():
    analysis = analyze_url("https://www.defaultbank.com.bd/personal/accounts")
    assert analysis.risk_score == 0
    assert analysis.verdict == "benign"
    assert analysis.indicators == []


def test_brand_impersonation_url_is_flagged_via_api(client, admin_headers):
    response = client.post(
        "/api/v1/phishing/analyze-url",
        headers=admin_headers,
        json={"url": "http://defaultbank-verify.xyz/login/account"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["analysis"]["verdict"] == "likely_phishing"
    codes = {item["code"] for item in body["analysis"]["indicators"]}
    assert {"brand_in_untrusted_domain", "credential_keywords", "suspicious_tld"} <= codes
    assert body["event"]["rule_id"] in ("PH-001", "PH-006", "PH-003")
    assert body["assessment"]["score"] >= 70
    assert body["incident"] is not None
    assert body["incident"]["classification"] == "phishing_campaign"


def test_lookalike_and_ip_literal():
    assert "lookalike_domain" in {item["code"] for item in analyze_url("https://defautbank.com.bd/secure-login").indicators}
    ip_analysis = analyze_url("http://198.51.100.20:8080/defaultbank/login")
    codes = {item["code"] for item in ip_analysis.indicators}
    assert "ip_literal_host" in codes and "nonstandard_port" in codes
    assert ip_analysis.verdict in ("suspicious", "likely_phishing")


def test_invalid_url_without_host(client, admin_headers):
    response = client.post("/api/v1/phishing/analyze-url", headers=admin_headers, json={"url": "http://"})
    assert response.status_code == 422


def test_message_report_social_engineering(client, admin_headers):
    response = client.post(
        "/api/v1/phishing/reports",
        headers=admin_headers,
        json={
            "subject": "URGENT: account suspended",
            "message_text": "Your account is blocked. Click here and verify your OTP and password within 24 hours.",
            "url": "http://defaultbank-verify.xyz/login",
            "entity_id": "mailbox-1",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["report_analysis"]["verdict"] in ("suspicious", "likely_phishing")
    assert "PH-007" in body["assessment"]["rule_ids"]
    assert body["assessment"]["score"] > 0


def test_dataset_precision_and_recall():
    from evaluate_phishing import evaluate

    result = evaluate()
    assert result["rows"] >= 20
    assert result["recall"] >= 0.9
    assert result["precision"] >= 0.9
    assert result["confusion"]["fn"] <= 1
    assert result["confusion"]["fp"] <= 1


def test_analyzer_never_fetches(client, admin_headers, monkeypatch):
    import socket

    def _blocked(*args, **kwargs):  # pragma: no cover - only runs on a defect
        raise AssertionError("The analyzer must not open network sockets")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    response = client.post(
        "/api/v1/phishing/analyze-url",
        headers=admin_headers,
        json={"url": "http://defaultbank-verify.xyz/login"},
    )
    assert response.status_code == 200
