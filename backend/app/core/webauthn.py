"""Strict WebAuthn (FIDO2) verification helpers using stdlib + cryptography.

Supports ES256 (P-256), EdDSA (Ed25519), and RS256 (RSA PKCS#1 v1.5 SHA-256).
Zero additional dependencies are required beyond ``cryptography``.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import struct
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

FLAG_UP = 0x01  # User Present
FLAG_UV = 0x04  # User Verified
FLAG_BE = 0x08  # Backup Eligible
FLAG_BS = 0x10  # Backup State
FLAG_AT = 0x40  # Attested Credential Data included

COSE_ALG_ES256 = -7
COSE_ALG_EDDSA = -8
COSE_ALG_RS256 = -257
SUPPORTED_ALGS = (COSE_ALG_ES256, COSE_ALG_EDDSA, COSE_ALG_RS256)

MAX_CBOR_DEPTH = 8
MAX_CBOR_ITEMS = 128
MAX_CREDENTIAL_ID_BYTES = 1023


class WebAuthnError(ValueError):
    """Raised when a WebAuthn registration or assertion payload is invalid."""


class PasskeyCloneError(WebAuthnError):
    """Raised when an authenticator signature counter fails to advance."""


@dataclass(frozen=True)
class VerifiedRegistration:
    credential_id: str
    public_key_cose: str
    algorithm: int
    sign_count: int
    aaguid: str
    backup_eligible: bool
    backup_state: bool


@dataclass(frozen=True)
class VerifiedAssertion:
    sign_count: int
    user_verified: bool
    backup_eligible: bool
    backup_state: bool


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    if not value or not isinstance(value, str):
        raise WebAuthnError("Missing base64url value.")
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise WebAuthnError("Invalid base64url encoding.") from exc


# ---------------------------------------------------------------- Bounded CBOR decoder

def _read_cbor_uint(data: bytes, offset: int, additional: int) -> tuple[int, int]:
    if additional < 24:
        return additional, offset
    if additional == 24:
        if offset + 1 > len(data):
            raise WebAuthnError("Truncated CBOR uint8.")
        return data[offset], offset + 1
    if additional == 25:
        if offset + 2 > len(data):
            raise WebAuthnError("Truncated CBOR uint16.")
        return struct.unpack_from(">H", data, offset)[0], offset + 2
    if additional == 26:
        if offset + 4 > len(data):
            raise WebAuthnError("Truncated CBOR uint32.")
        return struct.unpack_from(">I", data, offset)[0], offset + 4
    if additional == 27:
        if offset + 8 > len(data):
            raise WebAuthnError("Truncated CBOR uint64.")
        return struct.unpack_from(">Q", data, offset)[0], offset + 8
    raise WebAuthnError("Unsupported or indefinite-length CBOR item.")


def _decode_cbor_at(data: bytes, offset: int, depth: int) -> tuple[Any, int]:
    if depth > MAX_CBOR_DEPTH:
        raise WebAuthnError("CBOR nesting depth exceeded.")
    if offset >= len(data):
        raise WebAuthnError("Unexpected end of CBOR data.")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    additional = initial & 0x1F

    if major == 0:  # unsigned integer
        return _read_cbor_uint(data, offset, additional)
    if major == 1:  # negative integer
        val, offset = _read_cbor_uint(data, offset, additional)
        return -1 - val, offset
    if major == 2:  # byte string
        length, offset = _read_cbor_uint(data, offset, additional)
        if offset + length > len(data):
            raise WebAuthnError("Truncated CBOR byte string.")
        return data[offset : offset + length], offset + length
    if major == 3:  # text string
        length, offset = _read_cbor_uint(data, offset, additional)
        if offset + length > len(data):
            raise WebAuthnError("Truncated CBOR text string.")
        try:
            text = data[offset : offset + length].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WebAuthnError("Invalid UTF-8 in CBOR text string.") from exc
        return text, offset + length
    if major == 4:  # array
        count, offset = _read_cbor_uint(data, offset, additional)
        if count > MAX_CBOR_ITEMS:
            raise WebAuthnError("CBOR array exceeds item limit.")
        items = []
        for _ in range(count):
            item, offset = _decode_cbor_at(data, offset, depth + 1)
            items.append(item)
        return items, offset
    if major == 5:  # map
        count, offset = _read_cbor_uint(data, offset, additional)
        if count > MAX_CBOR_ITEMS:
            raise WebAuthnError("CBOR map exceeds item limit.")
        mapping: dict[Any, Any] = {}
        for _ in range(count):
            key, offset = _decode_cbor_at(data, offset, depth + 1)
            val, offset = _decode_cbor_at(data, offset, depth + 1)
            if not isinstance(key, (int, str, bytes)):
                raise WebAuthnError("Unsupported CBOR map key type.")
            mapping[key] = val
        return mapping, offset
    if major == 7:
        if additional == 20:
            return False, offset
        if additional == 21:
            return True, offset
        if additional == 22:
            return None, offset
    raise WebAuthnError(f"Unsupported CBOR major type {major}.")


def decode_cbor(data: bytes, *, require_exact: bool = True) -> tuple[Any, int]:
    """Decode one CBOR value with strict depth/size bounds."""
    if not data or len(data) > 65536:
        raise WebAuthnError("CBOR payload size out of bounds.")
    value, end = _decode_cbor_at(data, 0, 0)
    if require_exact and end != len(data):
        raise WebAuthnError("Trailing bytes after CBOR payload.")
    return value, end


# ---------------------------------------------------------------- COSE public keys

def parse_cose_public_key(cose_bytes: bytes) -> tuple[int, Any]:
    """Parse a COSE_Key CBOR blob into ``(alg, cryptography_public_key)``."""
    cose, _ = decode_cbor(cose_bytes, require_exact=True)
    if not isinstance(cose, dict):
        raise WebAuthnError("COSE key must be a CBOR map.")
    kty = cose.get(1)
    alg = cose.get(3)

    if kty == 2 and alg == COSE_ALG_ES256:  # EC2 / P-256
        crv = cose.get(-1)
        x = cose.get(-2)
        y = cose.get(-3)
        if crv != 1 or not isinstance(x, bytes) or not isinstance(y, bytes):
            raise WebAuthnError("Invalid ES256 COSE key parameters.")
        if len(x) != 32 or len(y) != 32:
            raise WebAuthnError("ES256 coordinates must be 32 bytes each.")
        numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"),
            int.from_bytes(y, "big"),
            ec.SECP256R1(),
        )
        return COSE_ALG_ES256, numbers.public_key()

    if kty == 1 and alg == COSE_ALG_EDDSA:  # OKP / Ed25519
        crv = cose.get(-1)
        x = cose.get(-2)
        if crv != 6 or not isinstance(x, bytes) or len(x) != 32:
            raise WebAuthnError("Invalid EdDSA COSE key parameters.")
        return COSE_ALG_EDDSA, ed25519.Ed25519PublicKey.from_public_bytes(x)

    if kty == 3 and alg == COSE_ALG_RS256:  # RSA
        n = cose.get(-1)
        e = cose.get(-2)
        if not isinstance(n, bytes) or not isinstance(e, bytes) or len(n) < 256:
            raise WebAuthnError("Invalid or weak RS256 COSE key parameters.")
        numbers = rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big"))
        return COSE_ALG_RS256, numbers.public_key()

    raise WebAuthnError("Unsupported WebAuthn public key algorithm.")


# ---------------------------------------------------------------- WebAuthn verification

def _verify_client_data(
    client_data_bytes: bytes,
    *,
    expected_type: str,
    expected_challenge: str,
    allowed_origins: list[str],
) -> None:
    try:
        client_data = json.loads(client_data_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WebAuthnError("Invalid clientDataJSON.") from exc
    if not isinstance(client_data, dict):
        raise WebAuthnError("clientDataJSON must be an object.")
    if client_data.get("type") != expected_type:
        raise WebAuthnError("Unexpected WebAuthn ceremony type.")
    challenge = str(client_data.get("challenge") or "")
    if not challenge or not hmac.compare_digest(challenge, expected_challenge):
        raise WebAuthnError("WebAuthn challenge mismatch.")
    origin = str(client_data.get("origin") or "").rstrip("/")
    allowed = {item.rstrip("/") for item in allowed_origins if item.strip()}
    if not origin or origin not in allowed:
        raise WebAuthnError("WebAuthn origin is not allowed.")


def _format_aaguid(raw: bytes) -> str:
    h = raw.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _verify_auth_data_header(
    auth_data: bytes,
    *,
    rp_id: str,
    require_user_verification: bool,
) -> tuple[int, int]:
    if len(auth_data) < 37:
        raise WebAuthnError("authenticatorData is too short.")
    expected_rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    if not hmac.compare_digest(auth_data[:32], expected_rp_hash):
        raise WebAuthnError("RP ID hash mismatch.")
    flags = auth_data[32]
    if not (flags & FLAG_UP):
        raise WebAuthnError("User presence flag was not set.")
    if require_user_verification and not (flags & FLAG_UV):
        raise WebAuthnError("User verification is required.")
    sign_count = struct.unpack_from(">I", auth_data, 33)[0]
    return flags, sign_count


def verify_registration_response(
    *,
    client_data_json_b64: str,
    attestation_object_b64: str,
    expected_challenge: str,
    rp_id: str,
    allowed_origins: list[str],
    require_user_verification: bool = False,
) -> VerifiedRegistration:
    client_data_bytes = b64url_decode(client_data_json_b64)
    _verify_client_data(
        client_data_bytes,
        expected_type="webauthn.create",
        expected_challenge=expected_challenge,
        allowed_origins=allowed_origins,
    )
    att_bytes = b64url_decode(attestation_object_b64)
    att_obj, _ = decode_cbor(att_bytes, require_exact=True)
    if not isinstance(att_obj, dict) or not isinstance(att_obj.get("authData"), bytes):
        raise WebAuthnError("Invalid attestationObject.")
    auth_data: bytes = att_obj["authData"]
    flags, sign_count = _verify_auth_data_header(
        auth_data, rp_id=rp_id, require_user_verification=require_user_verification
    )
    if not (flags & FLAG_AT):
        raise WebAuthnError("Attestation object is missing attested credential data.")
    if len(auth_data) < 55:
        raise WebAuthnError("Attested credential data is truncated.")
    aaguid = _format_aaguid(auth_data[37:53])
    cred_len = struct.unpack_from(">H", auth_data, 53)[0]
    if cred_len < 1 or cred_len > MAX_CREDENTIAL_ID_BYTES:
        raise WebAuthnError("Invalid credential ID length.")
    cred_end = 55 + cred_len
    if cred_end >= len(auth_data):
        raise WebAuthnError("Credential ID extends past authenticatorData.")
    credential_id_bytes = auth_data[55:cred_end]
    cose_tail = auth_data[cred_end:]
    _, consumed = decode_cbor(cose_tail, require_exact=False)
    cose_bytes = cose_tail[:consumed]
    alg, _ = parse_cose_public_key(cose_bytes)
    return VerifiedRegistration(
        credential_id=b64url_encode(credential_id_bytes),
        public_key_cose=b64url_encode(cose_bytes),
        algorithm=alg,
        sign_count=sign_count,
        aaguid=aaguid,
        backup_eligible=bool(flags & FLAG_BE),
        backup_state=bool(flags & FLAG_BS),
    )


def verify_authentication_response(
    *,
    client_data_json_b64: str,
    authenticator_data_b64: str,
    signature_b64: str,
    stored_public_key_cose_b64: str,
    stored_sign_count: int,
    expected_challenge: str,
    rp_id: str,
    allowed_origins: list[str],
    require_user_verification: bool = False,
) -> VerifiedAssertion:
    client_data_bytes = b64url_decode(client_data_json_b64)
    _verify_client_data(
        client_data_bytes,
        expected_type="webauthn.get",
        expected_challenge=expected_challenge,
        allowed_origins=allowed_origins,
    )
    auth_data = b64url_decode(authenticator_data_b64)
    flags, new_sign_count = _verify_auth_data_header(
        auth_data, rp_id=rp_id, require_user_verification=require_user_verification
    )
    signature = b64url_decode(signature_b64)
    cose_bytes = b64url_decode(stored_public_key_cose_b64)
    alg, pub_key = parse_cose_public_key(cose_bytes)

    signed_payload = auth_data + hashlib.sha256(client_data_bytes).digest()
    try:
        if alg == COSE_ALG_ES256:
            pub_key.verify(signature, signed_payload, ec.ECDSA(hashes.SHA256()))
        elif alg == COSE_ALG_EDDSA:
            pub_key.verify(signature, signed_payload)
        elif alg == COSE_ALG_RS256:
            pub_key.verify(signature, signed_payload, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise WebAuthnError("Unsupported algorithm.")
    except InvalidSignature as exc:
        raise WebAuthnError("Invalid WebAuthn assertion signature.") from exc

    if (stored_sign_count > 0 or new_sign_count > 0) and new_sign_count <= stored_sign_count:
        raise PasskeyCloneError(
            "Passkey signature counter did not advance; possible cloned authenticator."
        )

    return VerifiedAssertion(
        sign_count=new_sign_count,
        user_verified=bool(flags & FLAG_UV),
        backup_eligible=bool(flags & FLAG_BE),
        backup_state=bool(flags & FLAG_BS),
    )
