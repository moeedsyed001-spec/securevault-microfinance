"""
SecureVault Micro-Finance — CLI Authenticator Helper (RFC 6238 TOTP).

Displays the live rotating 6-digit TOTP codes and otpauth:// URIs for all
seeded demo accounts so evaluators can verify real MFA login from a terminal
or import a demo account into Google Authenticator / Authy.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from db.database import get_connection, get_user_totp_secret, init_db
from security.auth import get_current_totp, get_totp_uri
from security.crypto_manager import CryptoManager


def main() -> None:
    crypto = CryptoManager()
    init_db(crypto)
    conn = get_connection()
    rows = conn.execute("SELECT email, name, role, totp_secret_enc FROM users ORDER BY role").fetchall()
    conn.close()

    print("=" * 72)
    print("SecureVault RFC 6238 TOTP Authenticator — Live 6-Digit Demo Codes")
    print("Demo password for all seeded accounts: vault2026")
    print("=" * 72)
    for r in rows:
        secret = get_user_totp_secret(r, crypto)
        info = get_current_totp(secret)
        uri = get_totp_uri(secret, r["email"])
        print(f"\n  {r['name']} ({r['role']}) — {r['email']}")
        print(f"    Live TOTP Code : {info['code']}  (valid for {info['remaining_seconds']}s)")
        print(f"    otpauth URI    : {uri}")


if __name__ == "__main__":
    main()
