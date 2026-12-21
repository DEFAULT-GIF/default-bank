"""Shared helpers for the test suite."""
from __future__ import annotations

ADMIN_EMAIL = "admin@test.local"
ADMIN_PASSWORD = "AdminPass!12345"
USER_PASSWORD = "UserPass!12345"


def login(client, email: str = ADMIN_EMAIL, password: str = ADMIN_PASSWORD, totp_code: str | None = None):
    payload = {"email": email, "password": password}
    if totp_code is not None:
        payload["totp_code"] = totp_code
    return client.post("/api/v1/auth/login", json=payload)


def auth_headers(client, email: str = ADMIN_EMAIL, password: str = ADMIN_PASSWORD) -> dict[str, str]:
    response = login(client, email, password)
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def make_user(client, admin_headers: dict[str, str], email: str, role: str) -> dict:
    response = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"email": email, "full_name": role.title(), "password": USER_PASSWORD, "role": role},
    )
    assert response.status_code == 201, response.text
    return response.json()


def ingest(client, headers: dict[str, str], **event):
    payload = {"source_module": "identity", "category": "login_failure", "entity_id": "user:test-1", "is_synthetic": True}
    payload.update(event)
    response = client.post("/api/v1/events/ingest", headers=headers, json=payload)
    assert response.status_code == 201, response.text
    return response.json()
