"""Password hashing, signed tokens, TOTP and secret encryption helpers."""
from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import hmac
import json
import secrets
import struct
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import get_settings

SESSION_COOKIE_NAME = "db_session"
CSRF_COOKIE_NAME = "db_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"

# Memory-hard scrypt parameters (roughly 32 MB of memory per hash).
SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 128 * 1024 * 1024


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=SCRYPT_MAXMEM, dklen=32
    )


# ---------------------------------------------------------------- passwords

def hash_password(password: str) -> str:
    """Memory-hard scrypt with a random salt."""
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        parts = encoded.split("$")
        if parts[0] == "scrypt" and len(parts) == 6:
            _, n_s, r_s, p_s, salt_hex, digest_hex = parts
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(digest_hex)
            actual = _scrypt(password, salt, int(n_s), int(r_s), int(p_s))
            return hmac.compare_digest(actual, expected)
        if parts[0] == "pbkdf2_sha256" and len(parts) == 4:
            _, iterations_s, salt_hex, digest_hex = parts
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(digest_hex)
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, int(iterations_s)
            )
            return hmac.compare_digest(actual, expected)
        return False
    except (ValueError, TypeError, OverflowError):
        return False


def verify_dummy_password(password: str) -> None:
    """Run one scrypt hash check so an unknown account costs the same time as a real one."""
    verify_password(password, _dummy_password_hash())


def _dummy_password_hash() -> str:
    return _cached_dummy_password_hash()


@functools.lru_cache(maxsize=1)
def _cached_dummy_password_hash() -> str:
    return hash_password(secrets.token_urlsafe(24))


def password_needs_rehash(encoded: str) -> bool:
    """Return True when a stored hash uses an old scheme or weaker parameters."""
    try:
        parts = encoded.split("$")
        if parts[0] != "scrypt" or len(parts) != 6:
            return True
        _, n_s, r_s, p_s, _, _ = parts
        return (int(n_s), int(r_s), int(p_s)) != (SCRYPT_N, SCRYPT_R, SCRYPT_P)
    except (ValueError, TypeError):
        return True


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


# ---------------------------------------------------------------- CSRF token

def create_csrf_token(jti: str) -> str:
    """Derive the CSRF token for one session; it cannot be used with another session."""
    settings = get_settings()
    return hmac.new(
        settings.jwt_secret.encode("utf-8"),
        f"csrf:{jti}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_csrf_token(jti: str, token: str) -> bool:
    if not jti or not token:
        return False
    return hmac.compare_digest(create_csrf_token(jti), token)


# ---------------------------------------------------------------- secret encryption

def _totp_encryption_key() -> bytes:
    """Derive the MFA secret encryption key from the platform secret."""
    settings = get_settings()
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"defaultbank/totp/v1",
        info=b"totp-secret-encryption",
    ).derive(settings.jwt_secret.encode("utf-8"))


def encrypt_totp_secret(secret: str) -> str:
    """Encrypt a TOTP secret with AES-256-GCM before it is written to the database."""
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_totp_encryption_key()).encrypt(
        nonce, secret.encode("ascii"), b"defaultbank-totp-v1"
    )
    return "enc:v1:" + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_totp_secret(stored: str) -> str:
    """Decrypt a stored TOTP secret. Legacy plaintext values are read as-is."""
    if not stored:
        return ""
    if not stored.startswith("enc:v1:"):
        return stored
    try:
        raw = base64.urlsafe_b64decode(stored[len("enc:v1:") :].encode("ascii"))
        nonce, ciphertext = raw[:12], raw[12:]
        return AESGCM(_totp_encryption_key()).decrypt(
            nonce, ciphertext, b"defaultbank-totp-v1"
        ).decode("ascii")
    except (ValueError, binascii.Error):
        return ""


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
