"""
SecureVault Micro-Finance — Cryptographic Services & Key Management (Tasks 2 & 3).

Design choices:
- Data at rest (PII & TOTP secrets): AES-256-GCM (symmetric authenticated encryption)
  with 96-bit random nonces and record-bound Associated Data (AAD) so ciphertext
  cannot be modified or transplanted between customer records.
- Key hierarchy: Envelope encryption — a 256-bit Master KEK wraps a 256-bit DEK;
  HKDF-SHA256 derives isolated subkeys for PII encryption, TOTP secret encryption,
  and HMAC session signing.
- Integrity & non-repudiation (loan decisions & audit log): Ed25519 asymmetric
  digital signatures (256-bit security, fast verification on modest hardware).
- Data in transit: TLS 1.2/1.3 using an X.509 v3 ECDSA P-256 certificate generated
  with Subject Alternative Names for localhost and the office server IP (10.0.0.10).
"""

from __future__ import annotations

import base64
import datetime
import ipaddress
import json
import os
from pathlib import Path
from typing import Any, Dict

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

import config


class CryptoManager:
    """Manages key generation, envelope AES-256-GCM encryption, Ed25519 signatures, and TLS certs."""

    DEK_AAD = b"securevault:dek-wrap:v1"
    ENC_PREFIX = "enc:v1:"

    def __init__(self) -> None:
        config.KEYS_DIR.mkdir(parents=True, exist_ok=True)
        config.CERTS_DIR.mkdir(parents=True, exist_ok=True)

        self._kek = self._load_or_create_kek()
        self._dek = self._load_or_create_dek(self._kek)

        # Derive purpose-isolated 256-bit subkeys from DEK using HKDF-SHA256
        self._pii_key = self._derive_subkey(b"securevault:subkey:pii-aes256gcm:v1")
        self._mfa_key = self._derive_subkey(b"securevault:subkey:mfa-aes256gcm:v1")
        self._session_key = self._derive_subkey(b"securevault:subkey:session-hmac256:v1")

        self._signing_private, self._signing_public = self._load_or_create_signing_keys()

    # ------------------------------------------------------------------
    # Key Generation & Envelope Key Management
    # ------------------------------------------------------------------
    def _restrict_file_permissions(self, path: Path) -> None:
        """Apply owner-only POSIX mode where supported (no-op on restricted Windows ACLs)."""
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _serverless_seed(self, label: bytes) -> bytes:
        """Derive deterministic 32-byte material across Vercel serverless cold starts."""
        root = (
            os.environ.get("SECUREVAULT_SEED_SECRET")
            or os.environ.get("VERCEL_PROJECT_ID")
            or "securevault-vercel-serverless-v1"
        ).encode("utf-8")
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"securevault-serverless-hkdf-v1",
            info=label,
        ).derive(root)

    def _load_or_create_kek(self) -> bytes:
        if config.MASTER_KEY_PATH.exists():
            raw = base64.b64decode(config.MASTER_KEY_PATH.read_text(encoding="utf-8").strip())
            if len(raw) != 32:
                raise ValueError("Corrupted master KEK length")
            return raw

        kek = self._serverless_seed(b"kek") if config.IS_VERCEL else os.urandom(32)
        config.MASTER_KEY_PATH.write_text(base64.b64encode(kek).decode("ascii"), encoding="utf-8")
        self._restrict_file_permissions(config.MASTER_KEY_PATH)
        return kek

    def _load_or_create_dek(self, kek: bytes) -> bytes:
        aes_kek = AESGCM(kek)
        if config.WRAPPED_DEK_PATH.exists():
            blob = base64.b64decode(config.WRAPPED_DEK_PATH.read_text(encoding="utf-8").strip())
            nonce, ct = blob[:12], blob[12:]
            dek = aes_kek.decrypt(nonce, ct, self.DEK_AAD)
            if len(dek) != 32:
                raise ValueError("Corrupted unwrapped DEK length")
            return dek

        dek = self._serverless_seed(b"dek") if config.IS_VERCEL else os.urandom(32)
        nonce = os.urandom(12)
        wrapped = nonce + aes_kek.encrypt(nonce, dek, self.DEK_AAD)
        config.WRAPPED_DEK_PATH.write_text(
            base64.b64encode(wrapped).decode("ascii"), encoding="utf-8"
        )
        self._restrict_file_permissions(config.WRAPPED_DEK_PATH)
        return dek

    def _derive_subkey(self, info: bytes) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"securevault-microfinance-hkdf-salt-v1",
            info=info,
        )
        return hkdf.derive(self._dek)

    def _load_or_create_signing_keys(
        self,
    ) -> tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
        if config.SIGNING_PRIV_PATH.exists() and config.SIGNING_PUB_PATH.exists():
            priv = serialization.load_pem_private_key(
                config.SIGNING_PRIV_PATH.read_bytes(), password=None
            )
            pub = serialization.load_pem_public_key(config.SIGNING_PUB_PATH.read_bytes())
            if not isinstance(priv, ed25519.Ed25519PrivateKey) or not isinstance(
                pub, ed25519.Ed25519PublicKey
            ):
                raise ValueError("Invalid Ed25519 signing key files")
            return priv, pub

        if config.IS_VERCEL:
            priv = ed25519.Ed25519PrivateKey.from_private_bytes(self._serverless_seed(b"ed25519"))
        else:
            priv = ed25519.Ed25519PrivateKey.generate()
        pub = priv.public_key()

        config.SIGNING_PRIV_PATH.write_bytes(
            priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self._restrict_file_permissions(config.SIGNING_PRIV_PATH)

        config.SIGNING_PUB_PATH.write_bytes(
            pub.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        return priv, pub

    @property
    def session_hmac_key(self) -> bytes:
        return self._session_key

    def public_signing_key_pem(self) -> str:
        return config.SIGNING_PUB_PATH.read_text(encoding="utf-8")

    # ------------------------------------------------------------------
    # Field-Level Authenticated Encryption (AES-256-GCM)
    # ------------------------------------------------------------------
    def _select_key(self, purpose: str) -> bytes:
        if purpose == "pii":
            return self._pii_key
        if purpose == "mfa":
            return self._mfa_key
        raise ValueError(f"Unsupported encryption purpose: {purpose}")

    def encrypt_field(self, plaintext: str, aad: str, purpose: str = "pii") -> str:
        """
        Encrypt a sensitive string field using AES-256-GCM with a unique 96-bit nonce.
        The AAD binds ciphertext to its specific record and column (anti-swap protection).
        """
        aes = AESGCM(self._select_key(purpose))
        nonce = os.urandom(12)
        ct = aes.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
        encoded = base64.b64encode(nonce + ct).decode("ascii")
        return f"{self.ENC_PREFIX}{encoded}"

    def decrypt_field(self, token: str, aad: str, purpose: str = "pii") -> str:
        """
        Decrypt and authenticate an AES-256-GCM encrypted field.
        Raises cryptography.exceptions.InvalidTag if ciphertext or AAD was tampered with.
        """
        if not token.startswith(self.ENC_PREFIX):
            raise ValueError("Invalid encrypted field format")
        raw = base64.b64decode(token[len(self.ENC_PREFIX) :])
        nonce, ct = raw[:12], raw[12:]
        aes = AESGCM(self._select_key(purpose))
        plaintext_bytes = aes.decrypt(nonce, ct, aad.encode("utf-8"))
        return plaintext_bytes.decode("utf-8")

    def inspect_ciphertext(self, token: str) -> Dict[str, Any]:
        """Return non-sensitive metadata (algorithm, nonce hex, ciphertext preview) for audit/demo."""
        if not token.startswith(self.ENC_PREFIX):
            return {"encrypted": False}
        raw = base64.b64decode(token[len(self.ENC_PREFIX) :])
        return {
            "encrypted": True,
            "algorithm": "AES-256-GCM",
            "nonce_hex": raw[:12].hex(),
            "tag_bits": 128,
            "ciphertext_preview": token[:36] + "…",
            "total_bytes": len(raw),
        }

    # ------------------------------------------------------------------
    # Asymmetric Digital Signatures (Ed25519)
    # ------------------------------------------------------------------
    @staticmethod
    def canonical_bytes(payload: Dict[str, Any]) -> bytes:
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign_payload(self, payload: Dict[str, Any]) -> str:
        """Sign a canonical JSON payload with the Ed25519 private key (returns 128-char hex)."""
        sig = self._signing_private.sign(self.canonical_bytes(payload))
        return sig.hex()

    def verify_payload(self, payload: Dict[str, Any], signature_hex: str) -> bool:
        """Verify an Ed25519 hex signature against the public key."""
        try:
            sig = bytes.fromhex(signature_hex)
            self._signing_public.verify(sig, self.canonical_bytes(payload))
            return True
        except (ValueError, InvalidSignature):
            return False

    def sign_text(self, message: str) -> str:
        """Sign a UTF-8 string (e.g. an audit log entry hash) using Ed25519."""
        return self._signing_private.sign(message.encode("utf-8")).hex()

    def verify_text(self, message: str, signature_hex: str) -> bool:
        try:
            self._signing_public.verify(bytes.fromhex(signature_hex), message.encode("utf-8"))
            return True
        except (ValueError, InvalidSignature):
            return False

    # ------------------------------------------------------------------
    # Data-in-Transit: X.509 TLS Certificate Generation (ECDSA P-256)
    # ------------------------------------------------------------------
    def ensure_tls_certificate(self) -> tuple[Path, Path]:
        """Generate a self-signed ECDSA P-256 TLS certificate for HTTPS if missing."""
        if config.TLS_CERT_PATH.exists() and config.TLS_KEY_PATH.exists():
            return config.TLS_CERT_PATH, config.TLS_KEY_PATH

        tls_key = ec.generate_private_key(ec.SECP256R1())
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Islamabad"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureVault Micro-Finance"),
                x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
            ]
        )

        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(tls_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("localhost"),
                        x509.DNSName("securevault.local"),
                        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                        x509.IPAddress(ipaddress.IPv4Address("10.0.0.10")),
                    ]
                ),
                critical=False,
            )
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(tls_key, hashes.SHA256())
        )

        config.TLS_KEY_PATH.write_bytes(
            tls_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self._restrict_file_permissions(config.TLS_KEY_PATH)

        config.TLS_CERT_PATH.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return config.TLS_CERT_PATH, config.TLS_KEY_PATH


__all__ = ["CryptoManager", "InvalidTag"]
