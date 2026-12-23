"""WebAuthn / Passkeys end-to-end cryptographic verification tests."""
from __future__ import annotations

import hashlib
import json
import struct
import time
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from app.core.config import get_settings, security_configuration_errors
from app.core.security import totp_code
from app.core.utils import utcnow
from app.core.webauthn import (
    COSE_ALG_ES256,
    FLAG_AT,
    FLAG_UP,
    FLAG_UV,
    WebAuthnError,
    b64url_encode,
    decode_cbor,
)
from tests.helpers import ADMIN_EMAIL, ADMIN_PASSWORD, auth_headers


# Minimal CBOR encoder for test fixtures only.
def _cbor_uint(major: int, value: int) -> bytes:
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value < 256:
        return bytes([prefix | 24, value])
    if value < 65536:
        return bytes([prefix | 25]) + struct.pack(">H", value)
    return bytes([prefix | 26]) + struct.pack(">I", value)


def _cbor_encode(obj) -> bytes:
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_uint(0, obj)
        return _cbor_uint(1, -1 - obj)
    if isinstance(obj, bytes):
        return _cbor_uint(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _cbor_uint(3, len(raw)) + raw
    if isinstance(obj, list):
        return _cbor_uint(4, len(obj)) + b"".join(_cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        return _cbor_uint(5, len(obj)) + b"".join(
            _cbor_encode(k) + _cbor_encode(v) for k, v in obj.items()
        )
    raise TypeError(f"Unsupported type: {type(obj)}")


class _FakeAuthenticator:
    def __init__(self, rp_id: str, origin: str, credential_id: bytes = b"cred-hardware-key-1"):
        self.rp_id = rp_id
        self.origin = origin
        self.credential_id = credential_id
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        pub = self.private_key.public_key().public_numbers()
        self.cose_key = _cbor_encode(
            {
                1: 2,  # EC2
                3: COSE_ALG_ES256,
                -1: 1,  # P-256
                -2: pub.x.to_bytes(32, "big"),
                -3: pub.y.to_bytes(32, "big"),
            }
        )

    def make_attestation(self, challenge: str, *, origin: str | None = None, rp_id: str | None = None, sign_count: int = 1):
        client_data = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": challenge,
                "origin": origin or self.origin,
            }
        ).encode("utf-8")
        rp_hash = hashlib.sha256((rp_id or self.rp_id).encode("utf-8")).digest()
        flags = FLAG_UP | FLAG_UV | FLAG_AT
        aaguid = b"\x00" * 16
        auth_data = (
            rp_hash
            + bytes([flags])
            + struct.pack(">I", sign_count)
            + aaguid
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + self.cose_key
        )
        attestation = _cbor_encode({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "credential_id": b64url_encode(self.credential_id),
            "client_data_json": b64url_encode(client_data),
            "attestation_object": b64url_encode(attestation),
        }

    def make_assertion(
        self,
        challenge: str,
        *,
        sign_count: int,
        origin: str | None = None,
        rp_id: str | None = None,
        flags: int = FLAG_UP | FLAG_UV,
        corrupt_sig: bool = False,
    ):
        client_data = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": origin or self.origin,
            }
        ).encode("utf-8")
        rp_hash = hashlib.sha256((rp_id or self.rp_id).encode("utf-8")).digest()
        auth_data = rp_hash + bytes([flags]) + struct.pack(">I", sign_count)
        signed = auth_data + hashlib.sha256(client_data).digest()
        sig = bytearray(self.private_key.sign(signed, ec.ECDSA(hashes.SHA256())))
        if corrupt_sig:
            sig[-1] ^= 0xFF
        return {
            "credential_id": b64url_encode(self.credential_id),
            "client_data_json": b64url_encode(client_data),
            "authenticator_data": b64url_encode(auth_data),
            "signature": b64url_encode(bytes(sig)),
        }


def test_passkey_register_login_clone_detection_and_revoke(client, admin_headers):
    # Enable TOTP first and confirm registering a passkey keeps TOTP enabled as fallback.
    setup = client.post("/api/v1/auth/mfa/setup", headers=admin_headers)
    secret = setup.json()["secret"]
    code = totp_code(secret, int(time.time() // 30))
    assert client.post("/api/v1/auth/mfa/enable", headers=admin_headers, json={"code": code}).status_code == 200

    auth = _FakeAuthenticator("localhost", "http://localhost:5173")

    # 1. Start registration ceremony.
    opts = client.post("/api/v1/auth/passkeys/register/options", headers=admin_headers, json={"label": "YubiKey 5"})
    assert opts.status_code == 200, opts.text
    challenge_id = opts.json()["challenge_id"]
    challenge = opts.json()["publicKey"]["challenge"]

    # Wrong origin must be rejected (consumes challenge).
    bad_att = auth.make_attestation(challenge, origin="https://phishing.example")
    bad = client.post(
        "/api/v1/auth/passkeys/register/verify",
        headers=admin_headers,
        json={
            "challenge_id": challenge_id,
            **bad_att,
            "label": "YubiKey 5",
            "current_password": ADMIN_PASSWORD,
        },
    )
    assert bad.status_code == 400

    # Valid registration on a fresh challenge succeeds.
    opts2 = client.post("/api/v1/auth/passkeys/register/options", headers=admin_headers, json={"label": "YubiKey 5"})
    att = auth.make_attestation(opts2.json()["publicKey"]["challenge"], sign_count=1)
    created = client.post(
        "/api/v1/auth/passkeys/register/verify",
        headers=admin_headers,
        json={
            "challenge_id": opts2.json()["challenge_id"],
            **att,
            "label": "YubiKey 5",
            "transports": ["usb"],
            "current_password": ADMIN_PASSWORD,
        },
    )
    assert created.status_code == 201, created.text
    passkey_id = created.json()["id"]
    assert "public_key_cose" not in created.json()

    # Replaying the same registration challenge must fail.
    replayed = client.post(
        "/api/v1/auth/passkeys/register/verify",
        headers=admin_headers,
        json={
            "challenge_id": opts2.json()["challenge_id"],
            **att,
            "label": "Replay",
            "current_password": ADMIN_PASSWORD,
        },
    )
    assert replayed.status_code == 400

    # TOTP stays enabled as fallback.
    me = client.get("/api/v1/auth/me", headers=admin_headers).json()
    assert me["mfa_enabled"] is True

    # Unknown email returns decoy options with empty allowCredentials (no enumeration).
    decoy = client.post("/api/v1/auth/passkeys/login/options", json={"email": "ghost@test.local"})
    assert decoy.status_code == 200
    assert decoy.json()["publicKey"]["allowCredentials"] == []

    # 2. Valid passkey login with strictly increasing sign_count (2 > 1).
    login_opts = client.post("/api/v1/auth/passkeys/login/options", json={"email": ADMIN_EMAIL})
    assert login_opts.status_code == 200
    assert len(login_opts.json()["publicKey"]["allowCredentials"]) == 1
    assertion = auth.make_assertion(login_opts.json()["publicKey"]["challenge"], sign_count=2)
    logged_in = client.post(
        "/api/v1/auth/passkeys/login/verify",
        json={"challenge_id": login_opts.json()["challenge_id"], **assertion},
    )
    assert logged_in.status_code == 200, logged_in.text
    assert logged_in.json()["user"]["email"] == ADMIN_EMAIL
    assert logged_in.json()["access_token"]

    # 3. Corrupted signature is rejected.
    opts_bad_sig = client.post("/api/v1/auth/passkeys/login/options", json={"email": ADMIN_EMAIL})
    bad_sig = auth.make_assertion(opts_bad_sig.json()["publicKey"]["challenge"], sign_count=3, corrupt_sig=True)
    assert client.post(
        "/api/v1/auth/passkeys/login/verify",
        json={"challenge_id": opts_bad_sig.json()["challenge_id"], **bad_sig},
    ).status_code == 401

    # 4. Missing UP flag is rejected.
    opts_no_up = client.post("/api/v1/auth/passkeys/login/options", json={"email": ADMIN_EMAIL})
    no_up = auth.make_assertion(opts_no_up.json()["publicKey"]["challenge"], sign_count=3, flags=0)
    assert client.post(
        "/api/v1/auth/passkeys/login/verify",
        json={"challenge_id": opts_no_up.json()["challenge_id"], **no_up},
    ).status_code == 401

    # 5. Cloned authenticator (sign_count 2 <= stored 2) is blocked and audited.
    opts_clone = client.post("/api/v1/auth/passkeys/login/options", json={"email": ADMIN_EMAIL})
    cloned = auth.make_assertion(opts_clone.json()["publicKey"]["challenge"], sign_count=2)
    clone_res = client.post(
        "/api/v1/auth/passkeys/login/verify",
        json={"challenge_id": opts_clone.json()["challenge_id"], **cloned},
    )
    assert clone_res.status_code == 401
    assert "cloned" in clone_res.json()["detail"].lower()

    audit = client.get("/api/v1/audit?action=auth.passkey_clone_detected", headers=admin_headers)
    assert audit.status_code == 200
    assert audit.json()["total"] == 1

    # 6. Revoking requires password or TOTP (step-up).
    assert client.request("DELETE", f"/api/v1/auth/passkeys/{passkey_id}", headers=admin_headers, json={}).status_code == 403
    assert client.request(
        "DELETE",
        f"/api/v1/auth/passkeys/{passkey_id}",
        headers=admin_headers,
        json={"current_password": ADMIN_PASSWORD},
    ).status_code == 200

    # Revoked passkey cannot sign in.
    opts_after = client.post("/api/v1/auth/passkeys/login/options", json={"email": ADMIN_EMAIL})
    assert opts_after.json()["publicKey"]["allowCredentials"] == []
    after_assertion = auth.make_assertion(opts_after.json()["publicKey"]["challenge"], sign_count=5)
    assert client.post(
        "/api/v1/auth/passkeys/login/verify",
        json={"challenge_id": opts_after.json()["challenge_id"], **after_assertion},
    ).status_code == 401


def test_expired_challenge_and_deep_cbor_rejected(client, admin_headers):
    opts = client.post("/api/v1/auth/passkeys/register/options", headers=admin_headers, json={})
    cid = opts.json()["challenge_id"]
    from app.core.database import get_session_factory
    from app.models import WebAuthnChallenge

    db = get_session_factory()()
    try:
        row = db.get(WebAuthnChallenge, cid)
        assert row is not None
        row.expires_at = utcnow() - timedelta(seconds=5)
        db.commit()
    finally:
        db.close()

    res = client.post(
        "/api/v1/auth/passkeys/register/verify",
        headers=admin_headers,
        json={
            "challenge_id": cid,
            "credential_id": "abc",
            "client_data_json": "abc",
            "attestation_object": "abc",
            "current_password": ADMIN_PASSWORD,
        },
    )
    assert res.status_code == 400

    # Deeply nested CBOR array must raise WebAuthnError cleanly.
    nested = b"\x81" * 20 + b"\x00"
    with pytest.raises(WebAuthnError):
        decode_cbor(nested)


def test_production_validates_webauthn_settings(monkeypatch):
    monkeypatch.setenv("DB_ENV", "production")
    monkeypatch.setenv("JWT_SECRET", "a" * 48)
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "StrongProdPassword!123")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@localhost:5432/default_bank")
    monkeypatch.setenv("WEBAUTHN_RP_ID", "https://bad.example.com")
    monkeypatch.setenv("WEBAUTHN_ORIGINS", "http://insecure.example.com")
    get_settings.cache_clear()
    try:
        errors = security_configuration_errors(get_settings())
        assert any("WEBAUTHN_RP_ID" in err for err in errors)
        assert any("WEBAUTHN_ORIGINS" in err for err in errors)
    finally:
        get_settings.cache_clear()
