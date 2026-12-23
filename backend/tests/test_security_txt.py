"""RFC 9116 security.txt serving and validation tests."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from app.core.config import get_settings, security_configuration_errors

REPO_DIR = Path(__file__).resolve().parents[2]
STATIC_SECURITY_TXT = REPO_DIR / "frontend" / "public" / ".well-known" / "security.txt"


def _parse_fields(text: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition(":")
        assert sep == ":", f"Malformed security.txt line: {raw!r}"
        fields.setdefault(key.strip(), []).append(value.strip())
    return fields


def test_api_serves_rfc9116_security_txt(client):
    response = client.get("/.well-known/security.txt")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "public" in response.headers["cache-control"]
    assert response.text.endswith("\n")

    fields = _parse_fields(response.text)
    assert fields["Contact"]
    assert fields["Contact"][0].startswith(("mailto:", "https://", "tel:"))
    assert fields["Expires"]
    expires = datetime.fromisoformat(fields["Expires"][0].replace("Z", "+00:00"))
    assert expires > datetime.now(timezone.utc)
    assert fields["Preferred-Languages"]
    assert fields["Canonical"]
    assert fields["Policy"]

    redirect = client.get("/security.txt", follow_redirects=False)
    assert redirect.status_code == 301
    assert redirect.headers["location"] == "/.well-known/security.txt"


def test_security_txt_env_override_and_newline_sanitization(client, monkeypatch):
    monkeypatch.setenv("SECURITY_TXT_CONTACT", "mailto:security@example.bank\r\nInjected: yes")
    monkeypatch.setenv("SECURITY_TXT_EXPIRES", "2027-11-30T00:00:00.000Z")
    monkeypatch.setenv("SECURITY_TXT_CANONICAL", "https://api.example.bank/.well-known/security.txt")
    get_settings.cache_clear()
    try:
        response = client.get("/.well-known/security.txt")
        assert response.status_code == 200
        fields = _parse_fields(response.text)
        assert "Injected" not in fields
        assert fields["Contact"][0].startswith("mailto:security@example.bank")
        assert fields["Expires"] == ["2027-11-30T00:00:00.000Z"]
        assert fields["Canonical"] == ["https://api.example.bank/.well-known/security.txt"]
    finally:
        get_settings.cache_clear()


def test_production_rejects_invalid_security_txt_contact(monkeypatch):
    monkeypatch.setenv("DB_ENV", "production")
    monkeypatch.setenv("JWT_SECRET", "a" * 48)
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "StrongProdPassword!123")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@localhost:5432/default_bank")
    monkeypatch.setenv("SECURITY_TXT_CONTACT", "not-a-valid-contact")
    get_settings.cache_clear()
    try:
        errors = security_configuration_errors(get_settings())
        assert any("SECURITY_TXT_CONTACT" in err for err in errors)
    finally:
        get_settings.cache_clear()


def test_static_frontend_security_txt_is_valid():
    assert STATIC_SECURITY_TXT.is_file()
    text = STATIC_SECURITY_TXT.read_text(encoding="utf-8")
    fields = _parse_fields(text)
    assert fields["Contact"][0].startswith(("mailto:", "https://", "tel:"))
    expires = datetime.fromisoformat(fields["Expires"][0].replace("Z", "+00:00"))
    assert expires > datetime.now(timezone.utc)
    assert fields["Policy"]
