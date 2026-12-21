"""Password hashing, signed tokens and TOTP helpers (standard library only)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import struct
import time

from app.core.config import get_settings

# ---------------------------------------------------------------- passwords

def hash_password(password: str) -> str:
    """PBKDF2-HMAC-SHA256 with a random salt."""
    iterations = get_settings().pbkdf2_iterations
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, iterations_s, salt_hex, digest_hex = encoded.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(iterations_s)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def password_policy_errors(password: str) -> list[str]:
    errors: list[str] = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if not any(c.islower() for c in password):
        errors.append("Password must contain a lowercase letter.")
    if not any(c.isupper() for c in password):
        errors.append("Password must contain an uppercase letter.")
    if not any(c.isdigit() for c in password):
        errors.append("Password must contain a digit.")
    return errors


# ---------------------------------------------------------------- JWT (HS256)

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_access_token(
    subject: str,
    role: str,
    token_version: int,
    jti: str | None = None,
    scope: str = "full",
) -> tuple[str, str, int]:
    """Return (token, jti, expires_epoch).

    ``scope`` is ``full`` for normal sessions and ``mfa_setup`` for a restricted
    session that may only complete MFA enrolment.
    """
    settings = get_settings()
    now = int(time.time())
    exp = now + settings.access_token_minutes * 60
    jti = jti or secrets.token_hex(16)
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "role": role,
        "ver": token_version,
        "jti": jti,
        "scope": scope,
        "iat": now,
        "exp": exp,
        "iss": "default-bank",
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64url(json.dumps(payload, separators=(",", ":")).encode())
    )
    signature = hmac.new(
        settings.jwt_secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{signing_input}.{_b64url(signature)}", jti, exp


def decode_access_token(token: str) -> dict | None:
    """Return claims or None when the token is invalid or expired."""
    settings = get_settings()
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        signing_input = f"{header_b64}.{payload_b64}"
        expected = hmac.new(
            settings.jwt_secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected, _b64url_decode(sig_b64)):
            return None
        header = json.loads(_b64url_decode(header_b64))
        if header.get("alg") != "HS256":
            return None
        claims = json.loads(_b64url_decode(payload_b64))
        if int(claims.get("exp", 0)) < int(time.time()):
            return None
        if claims.get("iss") != "default-bank":
            return None
        return claims
    except (ValueError, KeyError, json.JSONDecodeError):
        return None


def create_portal_app_token(app_id: str, minutes: int = 10) -> tuple[str, int]:
    """Return (signed launch token, expires_epoch) for a static portal app."""
    settings = get_settings()
    now = int(time.time())
    exp = now + minutes * 60
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": app_id,
        "scope": "portal_app",
        "jti": secrets.token_hex(12),
        "iat": now,
        "exp": exp,
        "iss": "default-bank",
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64url(json.dumps(payload, separators=(",", ":")).encode())
    )
    signature = hmac.new(
        settings.jwt_secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{signing_input}.{_b64url(signature)}", exp


def verify_portal_app_token(token: str) -> dict | None:
    claims = decode_access_token(token)
    if not claims or claims.get("scope") != "portal_app":
        return None
    if not claims.get("sub"):
        return None
    return claims


# ---------------------------------------------------------------- TOTP (RFC 6238)

def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10**digits)).zfill(digits)


def verify_totp_counter(
    secret: str, code: str, window: int = 1, now: float | None = None
) -> int | None:
    """Return the matched time-step counter, or None when the code is invalid.

    Returning the counter lets callers block replay of a code that was already used.
    """
    if not secret or not code or not code.isdigit():
        return None
    counter = int((now if now is not None else time.time()) // 30)
    matched: int | None = None
    for delta in range(-window, window + 1):
        try:
            candidate = totp_code(secret, counter + delta)
        except (ValueError, binascii.Error):
            return None
        if hmac.compare_digest(candidate, code):
            matched = counter + delta
    return matched


def verify_totp(secret: str, code: str, window: int = 1, now: float | None = None) -> bool:
    return verify_totp_counter(secret, code, window=window, now=now) is not None


def totp_provisioning_uri(secret: str, email: str, issuer: str = "DEFAULT BANK") -> str:
    from urllib.parse import quote

    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
