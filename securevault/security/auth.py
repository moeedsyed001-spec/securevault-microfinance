"""
SecureVault Micro-Finance — Authentication, MFA & Session Security (Tasks 1 & 3).

Design choices:
- Passwords: Stored exclusively as salted Argon2id hashes (memory-hard KDF resistant
  to GPU/ASIC brute-force attacks). Plaintext passwords are never logged or persisted.
- MFA: RFC 6238 TOTP (6-digit codes, 30-second window) with secrets encrypted at rest
  using AES-256-GCM.
- Lockout: 3 consecutive wrong passwords lock the account for 30 seconds and raise an
  IT security alert + audit log entry.
- Session Tokens: Signed with HMAC-SHA256 using an HKDF-derived session key, backed by
  server-side revocation state in SQLite, stored in HttpOnly + Secure + SameSite=Strict
  cookies. Pre-MFA tokens are single-use and rotated into a fresh full session ID upon
  MFA verification (mitigating session fixation).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Dict, Optional, Tuple

import pyotp
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError

import config

_PASSWORD_HASHER = PasswordHasher(
    time_cost=config.ARGON2_TIME_COST,
    memory_cost=config.ARGON2_MEMORY_COST,
    parallelism=config.ARGON2_PARALLELISM,
    hash_len=config.ARGON2_HASH_LEN,
    salt_len=config.ARGON2_SALT_LEN,
    type=Type.ID,
)


# ---------------------------------------------------------------------------
# Argon2id Password Hashing
# ---------------------------------------------------------------------------
def hash_password(plaintext: str) -> str:
    """Hash a password using salted Argon2id."""
    return _PASSWORD_HASHER.hash(plaintext)


def verify_password(stored_hash: str, plaintext: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash in constant time."""
    try:
        return _PASSWORD_HASHER.verify(stored_hash, plaintext)
    except (VerifyMismatchError, InvalidHashError):
        return False


# ---------------------------------------------------------------------------
# RFC 6238 TOTP Multi-Factor Authentication
# ---------------------------------------------------------------------------
def generate_totp_secret() -> str:
    """Generate a cryptographically random Base32 TOTP secret (160 bits)."""
    return pyotp.random_base32(length=32)


def verify_totp_code(secret: str, code: str) -> bool:
    """Verify a 6-digit RFC 6238 TOTP code with +/- 1 window tolerance."""
    cleaned = (code or "").strip().replace(" ", "")
    if len(cleaned) != config.TOTP_DIGITS or not cleaned.isdigit():
        return False
    totp = pyotp.TOTP(secret, digits=config.TOTP_DIGITS, interval=config.TOTP_INTERVAL)
    return bool(totp.verify(cleaned, valid_window=config.TOTP_VALID_WINDOW))


def get_current_totp(secret: str) -> Dict[str, Any]:
    """Return current TOTP code and remaining validity seconds (for authenticator demo helper)."""
    totp = pyotp.TOTP(secret, digits=config.TOTP_DIGITS, interval=config.TOTP_INTERVAL)
    now = int(time.time())
    remaining = config.TOTP_INTERVAL - (now % config.TOTP_INTERVAL)
    return {
        "code": totp.now(),
        "remaining_seconds": remaining,
        "interval": config.TOTP_INTERVAL,
    }


def get_totp_uri(secret: str, email: str) -> str:
    """Build standard otpauth:// provisioning URI for Google Authenticator / Authy."""
    totp = pyotp.TOTP(secret, digits=config.TOTP_DIGITS, interval=config.TOTP_INTERVAL)
    return totp.provisioning_uri(name=email, issuer_name=config.TOTP_ISSUER)


# ---------------------------------------------------------------------------
# HMAC-SHA256 Signed Session Tokens
# ---------------------------------------------------------------------------
def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def create_signed_token(payload: Dict[str, Any], hmac_key: bytes) -> str:
    """
    Create an HMAC-SHA256 signed token: <b64url(json)>.<hex_hmac>.
    Any single-bit modification to the cookie payload or signature is immediately detected.
    """
    raw_json = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body = _b64url_encode(raw_json)
    sig = hmac.new(hmac_key, body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_signed_token(
    token: Optional[str], hmac_key: bytes
) -> Tuple[str, Optional[Dict[str, Any]]]:
    """
    Verify an HMAC-SHA256 signed session token.

    Returns (status, payload):
    - ("missing", None)   : no cookie provided
    - ("tampered", None)  : malformed format or invalid HMAC signature (attack detected!)
    - ("expired", None)   : valid signature but past expiration timestamp
    - ("ok", payload)     : cryptographically valid and unexpired token
    """
    if not token:
        return "missing", None

    parts = token.split(".")
    if len(parts) != 2:
        return "tampered", None

    body, provided_sig = parts
    expected_sig = hmac.new(hmac_key, body.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return "tampered", None

    try:
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
    except Exception:
        return "tampered", None

    if not isinstance(payload, dict) or "exp" not in payload or "sid" not in payload:
        return "tampered", None

    if time.time() > float(payload["exp"]):
        return "expired", None

    return "ok", payload


def new_session_id() -> str:
    """Generate a 256-bit cryptographically random session identifier."""
    return secrets.token_hex(32)
