"""Trusted proxy client IP resolution, anti-spoofing, rate limit and audit tests."""
from __future__ import annotations

from app.core.client_ip import resolve_client_ip
from app.core.config import get_settings
from app.core.rate_limit import limiter
from tests.helpers import ADMIN_EMAIL, ADMIN_PASSWORD


def test_untrusted_peer_cannot_spoof_forwarded_headers():
    assert (
        resolve_client_ip(
            "203.0.113.50",
            x_forwarded_for="198.51.100.99",
            x_real_ip="198.51.100.88",
            trusted_proxy_ips=("127.0.0.1", "10.0.0.0/8"),
        )
        == "203.0.113.50"
    )
    # Empty trust list ignores forwarded headers even from loopback.
    assert (
        resolve_client_ip(
            "127.0.0.1",
            x_forwarded_for="198.51.100.99",
            x_real_ip="198.51.100.88",
            trusted_proxy_ips=(),
        )
        == "127.0.0.1"
    )


def test_trusted_proxy_unwinds_right_to_left_and_blocks_spoofed_prefix():
    # Single trusted proxy appends the real client IP after attacker's forged prefix.
    assert (
        resolve_client_ip(
            "127.0.0.1",
            x_forwarded_for="1.1.1.1, 198.51.100.7",
            trusted_proxy_ips=("127.0.0.1",),
        )
        == "198.51.100.7"
    )
    # Multi-hop trusted proxy chain (edge -> internal LB -> app).
    assert (
        resolve_client_ip(
            "10.0.0.5",
            x_forwarded_for="1.2.3.4, 198.51.100.42, 10.0.0.9, 10.0.1.2",
            trusted_proxy_ips=("10.0.0.0/8",),
        )
        == "198.51.100.42"
    )
    # IPv6 trusted proxy.
    assert (
        resolve_client_ip(
            "::1",
            x_forwarded_for="2001:db8::99",
            trusted_proxy_ips=("::1",),
        )
        == "2001:db8::99"
    )


def test_malformed_or_oversized_forwarded_headers_are_ignored():
    assert (
        resolve_client_ip(
            "127.0.0.1",
            x_forwarded_for="198.51.100.1, not-an-ip",
            trusted_proxy_ips=("127.0.0.1",),
        )
        == "127.0.0.1"
    )
    assert (
        resolve_client_ip(
            "127.0.0.1",
            x_forwarded_for="198.51.100.1\r\nX-Injected: bad",
            trusted_proxy_ips=("127.0.0.1",),
        )
        == "127.0.0.1"
    )
    too_many = ", ".join(["198.51.100.1"] * 20)
    assert (
        resolve_client_ip(
            "127.0.0.1",
            x_forwarded_for=too_many,
            trusted_proxy_ips=("127.0.0.1",),
        )
        == "127.0.0.1"
    )
    # Valid X-Real-IP fallback when X-Forwarded-For is absent.
    assert (
        resolve_client_ip(
            "127.0.0.1",
            x_real_ip="198.51.100.77",
            trusted_proxy_ips=("127.0.0.1",),
        )
        == "198.51.100.77"
    )


def test_audit_and_rate_limit_use_trusted_proxy_ip(app_env, monkeypatch):
    monkeypatch.setenv("AUTH_RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setenv("TRUSTED_PROXY_IPS", "testclient,127.0.0.1")
    from fastapi.testclient import TestClient

    from app.main import create_app

    get_settings.cache_clear()
    limiter.reset()
    try:
        with TestClient(create_app()) as client:
            # Without a valid peer IP matching TRUSTED_PROXY_IPS (Starlette's TestClient uses "testclient"
            # which is not an IP address), forwarded headers must NOT be trusted.
            assert (
                resolve_client_ip(
                    "testclient",
                    x_forwarded_for="198.51.100.10",
                    trusted_proxy_ips=("testclient",),
                )
                == "testclient"
            )
            bad = {"email": "nobody@test.local", "password": "WrongPassword!1"}
            assert client.post("/api/v1/auth/login", json=bad, headers={"X-Forwarded-For": "198.51.100.1"}).status_code == 401
            assert client.post("/api/v1/auth/login", json=bad, headers={"X-Forwarded-For": "198.51.100.2"}).status_code == 401
            # Same untrusted peer rotating X-Forwarded-For must still hit 429!
            blocked = client.post("/api/v1/auth/login", json=bad, headers={"X-Forwarded-For": "198.51.100.3"})
            assert blocked.status_code == 429
    finally:
        get_settings.cache_clear()
        limiter.reset()


def test_trusted_peer_isolates_rate_limits_and_records_real_ip_in_audit(app_env, monkeypatch):
    monkeypatch.setenv("AUTH_RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setenv("TRUSTED_PROXY_IPS", "127.0.0.1")
    from fastapi.testclient import TestClient

    from app.main import create_app

    get_settings.cache_clear()
    limiter.reset()
    try:
        with TestClient(create_app(), client=("127.0.0.1", 50000)) as client:
            bad = {"email": "nobody@test.local", "password": "WrongPassword!1"}
            # Client A hits its limit (2 requests).
            assert client.post("/api/v1/auth/login", json=bad, headers={"X-Forwarded-For": "198.51.100.10"}).status_code == 401
            assert client.post("/api/v1/auth/login", json=bad, headers={"X-Forwarded-For": "198.51.100.10"}).status_code == 401
            assert client.post("/api/v1/auth/login", json=bad, headers={"X-Forwarded-For": "198.51.100.10"}).status_code == 429
            # Client B behind the same trusted proxy has its own bucket and succeeds.
            ok = client.post(
                "/api/v1/auth/login",
                json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
                headers={"X-Forwarded-For": "1.1.1.1, 198.51.100.20"},
            )
            assert ok.status_code == 200, ok.text
            headers = {
                "Authorization": f"Bearer {ok.json()['access_token']}",
                "X-Forwarded-For": "198.51.100.20",
            }
            audit = client.get("/api/v1/audit?action=auth.login_success", headers=headers)
            assert audit.status_code == 200
            assert audit.json()["items"][0]["ip_address"] == "198.51.100.20"
            assert audit.json()["items"][0]["details"]["ip"] == "198.51.100.20"
    finally:
        get_settings.cache_clear()
        limiter.reset()
