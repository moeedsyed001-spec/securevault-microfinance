"""
SecureVault Micro-Finance — Central Security & Application Configuration.

All cryptographic parameters, lockout thresholds, session lifetimes,
and network IDS thresholds are centralized here with explicit security
justifications referencing the CSC232 project constraints.
"""

import os
from pathlib import Path

# ---------------------------------------------------------------------------
# Filesystem paths (kept inside the project folder; never in temp/system dirs)
# On Vercel serverless deployments (/var/task is read-only), runtime writable
# artifacts (SQLite DB, generated keys/certs) are placed under /tmp.
# ---------------------------------------------------------------------------
IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))

BASE_DIR = Path(__file__).resolve().parent
RUNTIME_DIR = Path("/tmp/securevault_runtime") if IS_VERCEL else BASE_DIR
DATA_DIR = RUNTIME_DIR / "data"
KEYS_DIR = RUNTIME_DIR / "keys"
CERTS_DIR = RUNTIME_DIR / "certs"
BACKUPS_DIR = DATA_DIR / "backups"

DB_PATH = DATA_DIR / "securevault.db"
AUDIT_BACKUP_PATH = BACKUPS_DIR / "audit_backup.json"

MASTER_KEY_PATH = KEYS_DIR / "master.key"            # 256-bit KEK (Key Encryption Key)
WRAPPED_DEK_PATH = KEYS_DIR / "dek.enc"              # 256-bit DEK wrapped with KEK via AES-256-GCM
SIGNING_PRIV_PATH = KEYS_DIR / "signing_private.pem" # Ed25519 private signing key (PKCS#8)
SIGNING_PUB_PATH = KEYS_DIR / "signing_public.pem"   # Ed25519 public verification key

TLS_CERT_PATH = CERTS_DIR / "server.crt"             # X.509 TLS certificate (ECDSA P-256)
TLS_KEY_PATH = CERTS_DIR / "server.key"              # TLS private key

# ---------------------------------------------------------------------------
# Authentication & Credential Security (Task 1)
# ---------------------------------------------------------------------------
# Argon2id parameters tuned for modest office server hardware (~60-120 ms/hash):
# strong against GPU/ASIC cracking while keeping login snappy for 500 users.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536   # 64 MiB
ARGON2_PARALLELISM = 2
ARGON2_HASH_LEN = 32
ARGON2_SALT_LEN = 16

# Brute-force lockout policy (matches UI prototype & balances usability vs. security)
MAX_FAILED_ATTEMPTS = 3
LOCKOUT_DURATION_SECONDS = 30

# TOTP MFA (RFC 6238): 6-digit codes, 30-second step, +/- 1 step clock-skew tolerance
TOTP_DIGITS = 6
TOTP_INTERVAL = 30
TOTP_VALID_WINDOW = 1
TOTP_ISSUER = "SecureVault Micro-Finance"

# ---------------------------------------------------------------------------
# Session Security (Task 3)
# ---------------------------------------------------------------------------
# Shorter idle timeouts reduce stolen-cookie exposure while avoiding frequent
# re-authentication for loan officers processing applications.
SESSION_COOKIE_NAME = "sv_session"
PRE_MFA_COOKIE_NAME = "sv_premfa"
SESSION_TTL_BY_ROLE = {
    "officer": 1800,   # 30 minutes (high-frequency workflow)
    "auditor": 1800,   # 30 minutes
    "it": 1200,        # 20 minutes (privileged network controls)
    "customer": 900,   # 15 minutes (personal financial portal)
}
PRE_MFA_TTL_SECONDS = 180  # 3 minutes to complete step 2 (TOTP)

# ---------------------------------------------------------------------------
# Network Defence & IDS Thresholds (Task 5)
# ---------------------------------------------------------------------------
# Detection vs. false alarms trade-off:
# Alert and auto-block only after 5 repeated suspicious events within 10 seconds,
# preventing single stray packets or benign ARP cache refreshes from causing noise.
IDS_EVENT_THRESHOLD = 5
IDS_WINDOW_SECONDS = 10
OFFICE_SUBNET = "10.0.0.0/24"
GATEWAY_IP = "10.0.0.1"
GATEWAY_TRUSTED_MAC = "00:1a:2b:3c:4d:01"

# ---------------------------------------------------------------------------
# Server Binding
# ---------------------------------------------------------------------------
DEFAULT_HOST = "127.0.0.1"
DEFAULT_HTTPS_PORT = 8443
DEFAULT_HTTP_PORT = 5000
