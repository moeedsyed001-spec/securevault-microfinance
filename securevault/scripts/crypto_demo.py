"""
SecureVault Micro-Finance — End-to-End Cryptography Demo & Hardware Benchmark (Tasks 2 & 3).

Demonstrates:
1. Key generation & envelope key hierarchy (256-bit KEK -> wrapped 256-bit DEK -> HKDF-SHA256 subkeys)
2. Field-level AES-256-GCM encryption, decryption, and AAD tamper/record-swap rejection
3. Ed25519 asymmetric keypair signing, verification, and decision tampering rejection
4. Direct inspection of SQLite database proving PII is never stored in plaintext
5. Real performance benchmarks on this host hardware to justify algorithm & key-size trade-offs
"""

from __future__ import annotations

import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
from db.database import init_db
from security.auth import hash_password, verify_password
from security.crypto_manager import CryptoManager, InvalidTag


def main() -> None:
    print("=" * 74)
    print("SecureVault Micro-Finance — End-to-End Cryptography Proof & Benchmarks")
    print("=" * 74)

    crypto = CryptoManager()
    init_db(crypto)
    cert_path, key_path = crypto.ensure_tls_certificate()

    print("\n[1] Key Hierarchy & TLS Certificate Artifacts")
    print(f"    Master KEK (256-bit)      : {config.MASTER_KEY_PATH} ({config.MASTER_KEY_PATH.stat().st_size} bytes b64)")
    print(f"    Wrapped DEK (AES-256-GCM) : {config.WRAPPED_DEK_PATH} ({config.WRAPPED_DEK_PATH.stat().st_size} bytes b64)")
    print(f"    Ed25519 Private Key       : {config.SIGNING_PRIV_PATH}")
    print(f"    Ed25519 Public Key        : {config.SIGNING_PUB_PATH}")
    print(f"    TLS X.509 Cert (P-256)    : {cert_path}")
    print(f"    TLS Private Key           : {key_path}")

    print("\n[2] AES-256-GCM Field Encryption, Decryption & AAD Anti-Swap Proof")
    sample_cnic = "35202-1234567-1"
    aad_ayesha = "app:A-1041:national_id"
    aad_usman = "app:A-1042:national_id"

    token = crypto.encrypt_field(sample_cnic, aad=aad_ayesha, purpose="pii")
    recovered = crypto.decrypt_field(token, aad=aad_ayesha, purpose="pii")
    meta = crypto.inspect_ciphertext(token)
    print(f"    Plaintext  : {sample_cnic}")
    print(f"    Ciphertext : {token}")
    print(f"    Nonce (96b): {meta['nonce_hex']}  |  Auth Tag: {meta['tag_bits']}-bit")
    print(f"    Decrypted  : {recovered}")
    assert recovered == sample_cnic

    # Attempt record-swap attack (decrypt Ayesha's ciphertext under Usman's AAD)
    try:
        crypto.decrypt_field(token, aad=aad_usman, purpose="pii")
        raise AssertionError("AAD swap should have failed!")
    except InvalidTag:
        print("    Anti-Swap  : PASS (InvalidTag raised when transplanted to A-1042)")

    print("\n[3] Ed25519 Digital Signature on Loan Decision & Tamper Rejection")
    decision_payload = {
        "application_id": "A-1041",
        "decision": "Approved",
        "officer_email": "imran@securevault.pk",
        "amount": 60000,
        "decided_at": "2026-12-19 10:15:00",
    }
    sig = crypto.sign_payload(decision_payload)
    print(f"    Payload    : {decision_payload}")
    print(f"    Signature  : {sig[:32]}… ({len(sig)//2} bytes)")
    assert crypto.verify_payload(decision_payload, sig) is True
    print("    Verify OK  : PASS")

    tampered = dict(decision_payload, amount=600000)
    assert crypto.verify_payload(tampered, sig) is False
    print("    Tamper Amt : PASS (Ed25519 rejected amount 60000 -> 600000)")

    print("\n[4] Direct SQLite Storage Inspection (Zero Plaintext PII on Disk)")
    conn = sqlite3.connect(config.DB_PATH)
    row = conn.execute(
        "SELECT id, national_id_masked, national_id_enc, monthly_income_enc FROM loan_applications WHERE id='A-1041'"
    ).fetchone()
    conn.close()
    print(f"    Row A-1041 masked CNIC : {row[1]}")
    print(f"    Row A-1041 raw DB CNIC : {row[2][:48]}…")
    print(f"    Row A-1041 raw DB Inc  : {row[3][:48]}…")
    assert "35202-1234567-1" not in row[2]
    assert "85000" not in row[3]
    print("    Storage    : PASS (raw CNIC and income never appear in SQLite)")

    print("\n[5] Performance Benchmarks on This Host Hardware")
    t0 = time.perf_counter()
    h = hash_password("vault2026")
    t_argon_hash = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    assert verify_password(h, "vault2026")
    t_argon_verify = (time.perf_counter() - t0) * 1000

    n_aes = 1000
    t0 = time.perf_counter()
    for i in range(n_aes):
        c = crypto.encrypt_field("35202-1234567-1", aad=f"bench:{i}", purpose="pii")
        crypto.decrypt_field(c, aad=f"bench:{i}", purpose="pii")
    t_aes_pair_us = ((time.perf_counter() - t0) / n_aes) * 1_000_000

    n_ed = 500
    t0 = time.perf_counter()
    for _ in range(n_ed):
        s = crypto.sign_payload(decision_payload)
        crypto.verify_payload(decision_payload, s)
    t_ed_pair_us = ((time.perf_counter() - t0) / n_ed) * 1_000_000

    print(f"    Argon2id (t=3, 64MiB, p=2) hash   : {t_argon_hash:.1f} ms")
    print(f"    Argon2id (t=3, 64MiB, p=2) verify : {t_argon_verify:.1f} ms")
    print(f"    AES-256-GCM enc+dec per field     : {t_aes_pair_us:.1f} us ({1_000_000/t_aes_pair_us:,.0f} ops/sec)")
    print(f"    Ed25519 sign+verify per decision  : {t_ed_pair_us:.1f} us ({1_000_000/t_ed_pair_us:,.0f} ops/sec)")
    print("\n[+] All cryptographic proofs passed.")


if __name__ == "__main__":
    main()
