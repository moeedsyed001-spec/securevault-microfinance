"""
SecureVault Micro-Finance — Encrypted SQLite Persistence Layer (Tasks 1–5).

Tables:
- users            : Argon2id password hash, AES-256-GCM encrypted TOTP secret, lockout counters.
- sessions         : Server-side session registry (supports instant logout revocation & MFA rotation).
- loan_applications: Customer PII (national_id, monthly_income, repayment_history) stored ONLY
                     as AES-256-GCM ciphertext bound via record-specific AAD; decisions carry
                     full Ed25519 digital signatures + canonical payload for independent verification.
- audit_log        : Append-only SHA-256 hash-chained + Ed25519-signed security audit log.
- firewall_rules   : Managed default-deny firewall rules displayed/controlled by IT operations.
- network_alerts   : Live intrusion/network-defence alerts (ARP spoofing, port scans, tampering).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import sqlite3
from typing import Any, Dict, List, Optional

import config
from security.audit import append_audit_log
from security.auth import generate_totp_secret, hash_password
from security.crypto_manager import CryptoManager

# Seed accounts matching the SecureVault Micro-Finance UI prototype
SEED_USERS = [
    {
        "email": "imran@securevault.pk",
        "name": "Imran Raza",
        "role": "officer",
        "password": "vault2026",
        "mfa_enabled": True,
    },
    {
        "email": "sana@securevault.pk",
        "name": "Sana Malik",
        "role": "auditor",
        "password": "vault2026",
        "mfa_enabled": True,
    },
    {
        "email": "ayesha.khan@mail.pk",
        "name": "Ayesha Khan",
        "role": "customer",
        "password": "vault2026",
        "mfa_enabled": False,
    },
    {
        "email": "bilal@securevault.pk",
        "name": "Bilal Ahmed",
        "role": "it",
        "password": "vault2026",
        "mfa_enabled": True,
    },
]

# Seed loan applications matching the UI prototype records
SEED_APPLICATIONS = [
    {
        "id": "A-1041",
        "customer_name": "Ayesha Khan",
        "customer_email": "ayesha.khan@mail.pk",
        "amount": 60000,
        "term_months": 12,
        "monthly_income": "85000",
        "national_id": "35202-1234567-1",
        "repayment_history": "No missed payments (3/12 on-time score)",
        "status": "Pending",
        "risk": "Low",
        "decided_by": None,
    },
    {
        "id": "A-1042",
        "customer_name": "Usman Tariq",
        "customer_email": "usman.tariq@mail.pk",
        "amount": 150000,
        "term_months": 24,
        "monthly_income": "70000",
        "national_id": "61101-7654321-9",
        "repayment_history": "1 late installment in 2025 (14 days overdue)",
        "status": "Pending",
        "risk": "High",
        "decided_by": None,
    },
    {
        "id": "A-1043",
        "customer_name": "Hina Shah",
        "customer_email": "hina.shah@mail.pk",
        "amount": 40000,
        "term_months": 6,
        "monthly_income": "55000",
        "national_id": "37405-2223334-5",
        "repayment_history": "First-time borrower; verified payroll",
        "status": "Pending",
        "risk": "Low",
        "decided_by": None,
    },
    {
        "id": "A-1044",
        "customer_name": "Farhan Ali",
        "customer_email": "farhan.ali@mail.pk",
        "amount": 90000,
        "term_months": 18,
        "monthly_income": "95000",
        "national_id": "42101-9998887-3",
        "repayment_history": "No missed payments (previous loan paid in full)",
        "status": "Approved",
        "risk": "Medium",
        "decided_by": "imran@securevault.pk",
    },
    {
        "id": "A-1045",
        "customer_name": "Zainab Noor",
        "customer_email": "zainab.noor@mail.pk",
        "amount": 25000,
        "term_months": 6,
        "monthly_income": "40000",
        "national_id": "33100-5556661-7",
        "repayment_history": "High existing debt-to-income ratio",
        "status": "Rejected",
        "risk": "Medium",
        "decided_by": "imran@securevault.pk",
    },
]

SEED_FIREWALL_RULES = [
    ("HTTPS (443 / 8443)", "Office network (10.0.0.0/24)", "Server (10.0.0.10)", "Allow", 1),
    ("SSH (22)", "IT workstation only (10.0.0.12)", "Server (10.0.0.10)", "Allow", 1),
    ("Database (5432)", "Server only (127.0.0.1)", "Database", "Allow", 1),
    ("Everything else", "Anywhere", "Anywhere", "Block", 1),
]

SEED_ALERTS = [
    (
        "14:02:11",
        "Duplicate ARP replies for gateway",
        "10.0.0.12",
        "Blocked",
        "high",
        "10.0.0.12 claimed the gateway address 10.0.0.1 six times in 10 seconds (threshold: 5/10s).",
    ),
    (
        "13:47:30",
        "Port scan, 40 ports in 2 s",
        "10.0.0.15",
        "Watching",
        "medium",
        "Rapid TCP SYN probe across 40 closed ports on server 10.0.0.10.",
    ),
]


def get_connection() -> sqlite3.Connection:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def mask_national_id(nid: str) -> str:
    """Mask CNIC so only the final 5 characters appear in queue/summary screens."""
    return "•••••-•••" + nid[-5:]


def init_db(crypto: CryptoManager) -> None:
    """Create schema if needed and populate initial encrypted seed data."""
    conn = get_connection()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                email TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                totp_secret_enc TEXT NOT NULL,
                mfa_enabled INTEGER NOT NULL DEFAULT 1,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                lock_until REAL NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS sessions (
                sid TEXT PRIMARY KEY,
                email TEXT NOT NULL,
                role TEXT NOT NULL,
                stage TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (email) REFERENCES users(email)
            );

            CREATE TABLE IF NOT EXISTS loan_applications (
                id TEXT PRIMARY KEY,
                customer_name TEXT NOT NULL,
                customer_email TEXT NOT NULL,
                amount INTEGER NOT NULL,
                term_months INTEGER NOT NULL,
                risk TEXT NOT NULL,
                status TEXT NOT NULL,
                national_id_masked TEXT NOT NULL,
                national_id_enc TEXT NOT NULL,
                monthly_income_enc TEXT NOT NULL,
                repayment_history_enc TEXT NOT NULL,
                decided_by TEXT,
                decided_at TEXT,
                decision_payload TEXT,
                decision_signature TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                seq INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                actor_name TEXT NOT NULL,
                actor_email TEXT NOT NULL,
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                result TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                signature TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS firewall_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_name TEXT NOT NULL,
                source TEXT NOT NULL,
                destination TEXT NOT NULL,
                action TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS network_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                response TEXT NOT NULL,
                severity TEXT NOT NULL,
                details TEXT NOT NULL
            );
            """
        )

        # Lightweight migration for existing local DBs created before mfa_enabled was added
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "mfa_enabled" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 1")
            conn.execute("UPDATE users SET mfa_enabled = 0 WHERE role = 'customer'")

        # Seed users if empty
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            for u in SEED_USERS:
                pw_hash = hash_password(u["password"])
                if config.IS_VERCEL:
                    digest = hmac.new(
                        crypto.session_hmac_key,
                        f"totp:{u['email']}".encode("utf-8"),
                        hashlib.sha256,
                    ).digest()[:20]
                    totp_secret = base64.b32encode(digest).decode("ascii")
                else:
                    totp_secret = generate_totp_secret()
                totp_enc = crypto.encrypt_field(
                    totp_secret, aad=f"user:{u['email']}:totp_secret", purpose="mfa"
                )
                conn.execute(
                    """
                    INSERT INTO users (email, name, role, password_hash, totp_secret_enc, mfa_enabled)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        u["email"],
                        u["name"],
                        u["role"],
                        pw_hash,
                        totp_enc,
                        1 if u.get("mfa_enabled", True) else 0,
                    ),
                )

        # Seed loan applications with AES-256-GCM encrypted PII and Ed25519 signatures for decided rows
        if conn.execute("SELECT COUNT(*) FROM loan_applications").fetchone()[0] == 0:
            for app in SEED_APPLICATIONS:
                nid_enc = crypto.encrypt_field(
                    app["national_id"], aad=f"app:{app['id']}:national_id", purpose="pii"
                )
                inc_enc = crypto.encrypt_field(
                    app["monthly_income"], aad=f"app:{app['id']}:monthly_income", purpose="pii"
                )
                rep_enc = crypto.encrypt_field(
                    app["repayment_history"],
                    aad=f"app:{app['id']}:repayment_history",
                    purpose="pii",
                )

                decided_at = None
                payload_json = None
                sig = None
                if app["status"] in ("Approved", "Rejected"):
                    decided_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    payload = {
                        "application_id": app["id"],
                        "decision": app["status"],
                        "officer_email": app["decided_by"],
                        "amount": app["amount"],
                        "decided_at": decided_at,
                    }
                    payload_json = json.dumps(payload, sort_keys=True)
                    sig = crypto.sign_payload(payload)

                conn.execute(
                    """
                    INSERT INTO loan_applications (
                        id, customer_name, customer_email, amount, term_months, risk, status,
                        national_id_masked, national_id_enc, monthly_income_enc, repayment_history_enc,
                        decided_by, decided_at, decision_payload, decision_signature
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        app["id"],
                        app["customer_name"],
                        app["customer_email"],
                        app["amount"],
                        app["term_months"],
                        app["risk"],
                        app["status"],
                        mask_national_id(app["national_id"]),
                        nid_enc,
                        inc_enc,
                        rep_enc,
                        app["decided_by"],
                        decided_at,
                        payload_json,
                        sig,
                    ),
                )

        if conn.execute("SELECT COUNT(*) FROM firewall_rules").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO firewall_rules (rule_name, source, destination, action, enabled) VALUES (?, ?, ?, ?, ?)",
                SEED_FIREWALL_RULES,
            )

        if conn.execute("SELECT COUNT(*) FROM network_alerts").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO network_alerts (timestamp, event, source_ip, response, severity, details) VALUES (?, ?, ?, ?, ?, ?)",
                SEED_ALERTS,
            )

        if conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 0:
            append_audit_log(
                conn,
                crypto,
                actor_name="System",
                actor_email="system@securevault.pk",
                actor_role="system",
                action="SYSTEM INIT",
                target="Encrypted DB & Ed25519 keys initialized",
                result="ok",
            )

        conn.commit()
    finally:
        conn.close()


def decrypt_customer_record(row: sqlite3.Row, crypto: CryptoManager) -> Dict[str, Any]:
    """Decrypt a customer's AES-256-GCM PII fields using record-bound AAD."""
    app_id = row["id"]
    nid = crypto.decrypt_field(row["national_id_enc"], aad=f"app:{app_id}:national_id", purpose="pii")
    inc = int(
        crypto.decrypt_field(
            row["monthly_income_enc"], aad=f"app:{app_id}:monthly_income", purpose="pii"
        )
    )
    rep = crypto.decrypt_field(
        row["repayment_history_enc"], aad=f"app:{app_id}:repayment_history", purpose="pii"
    )
    return {
        "id": app_id,
        "customer_name": row["customer_name"],
        "customer_email": row["customer_email"],
        "amount": row["amount"],
        "term_months": row["term_months"],
        "risk": row["risk"],
        "status": row["status"],
        "national_id": nid,
        "national_id_masked": row["national_id_masked"],
        "monthly_income": inc,
        "repayment_history": rep,
        "decided_by": row["decided_by"],
        "decided_at": row["decided_at"],
        "decision_signature": row["decision_signature"],
        "encryption_meta": {
            "national_id": crypto.inspect_ciphertext(row["national_id_enc"]),
            "monthly_income": crypto.inspect_ciphertext(row["monthly_income_enc"]),
            "repayment_history": crypto.inspect_ciphertext(row["repayment_history_enc"]),
        },
    }


def add_network_alert(
    conn: sqlite3.Connection,
    event: str,
    source_ip: str,
    response: str,
    severity: str,
    details: str,
) -> Dict[str, Any]:
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    cur = conn.execute(
        """
        INSERT INTO network_alerts (timestamp, event, source_ip, response, severity, details)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (ts, event, source_ip, response, severity, details),
    )
    conn.commit()
    return {
        "id": cur.lastrowid,
        "timestamp": ts,
        "event": event,
        "source_ip": source_ip,
        "response": response,
        "severity": severity,
        "details": details,
    }


def get_user_totp_secret(row: sqlite3.Row, crypto: CryptoManager) -> str:
    return crypto.decrypt_field(
        row["totp_secret_enc"], aad=f"user:{row['email']}:totp_secret", purpose="mfa"
    )
