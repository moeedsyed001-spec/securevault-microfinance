"""
SecureVault Micro-Finance — Tamper-Evident Hash-Chained Audit Log (Task 3).

Each audit entry is linked to its predecessor via SHA-256 AND digitally signed
with the server's Ed25519 private key:
    entry_hash = SHA-256(prev_hash || seq || timestamp || actor_email || actor_role || action || target || result)
    signature  = Ed25519_Sign(entry_hash)

Why both a hash chain AND Ed25519 signatures?
- The hash chain detects deletion, reordering, or modification of any historical row.
- The Ed25519 signature prevents an attacker with direct SQLite write access from
  recomputing the entire hash chain unless they also exfiltrated the private signing key.
- An automatic signed backup snapshot allows graceful recovery after a tampering incident.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import sqlite3
from typing import Any, Dict, List

import config
from security.crypto_manager import CryptoManager

GENESIS_HASH = "0" * 64


def compute_entry_hash(
    prev_hash: str,
    seq: int,
    timestamp: str,
    actor_email: str,
    actor_role: str,
    action: str,
    target: str,
    result: str,
) -> str:
    """Deterministically compute the SHA-256 chain hash for an audit log row."""
    material = "|".join(
        [
            prev_hash,
            str(seq),
            timestamp,
            actor_email,
            actor_role,
            action,
            target,
            result,
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def append_audit_log(
    conn: sqlite3.Connection,
    crypto: CryptoManager,
    actor_name: str,
    actor_email: str,
    actor_role: str,
    action: str,
    target: str,
    result: str = "ok",
    sync_backup: bool = True,
) -> Dict[str, Any]:
    """Append a new tamper-evident entry to audit_log and update the backup snapshot."""
    row = conn.execute(
        "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        seq = 1
        prev_hash = GENESIS_HASH
    else:
        seq = int(row["seq"]) + 1
        prev_hash = row["entry_hash"]

    timestamp = datetime.datetime.now().strftime("%H:%M:%S")
    entry_hash = compute_entry_hash(
        prev_hash, seq, timestamp, actor_email, actor_role, action, target, result
    )
    signature = crypto.sign_text(entry_hash)

    conn.execute(
        """
        INSERT INTO audit_log
            (seq, timestamp, actor_name, actor_email, actor_role, action, target, result, prev_hash, entry_hash, signature)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            seq,
            timestamp,
            actor_name,
            actor_email,
            actor_role,
            action,
            target,
            result,
            prev_hash,
            entry_hash,
            signature,
        ),
    )
    conn.commit()

    entry = {
        "seq": seq,
        "timestamp": timestamp,
        "actor_name": actor_name,
        "actor_email": actor_email,
        "actor_role": actor_role,
        "action": action,
        "target": target,
        "result": result,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "signature": signature,
    }
    if sync_backup:
        export_audit_backup(conn, crypto)
    return entry


def verify_audit_chain(conn: sqlite3.Connection, crypto: CryptoManager) -> Dict[str, Any]:
    """
    Verify every row in audit_log for:
    1. Sequential numbering (no deleted/missing rows)
    2. prev_hash linkage to previous entry
    3. Recomputed SHA-256 digest matches stored entry_hash
    4. Ed25519 digital signature over entry_hash is valid
    """
    rows = conn.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()
    prev_hash = GENESIS_HASH

    for idx, r in enumerate(rows):
        expected_seq = idx + 1
        if int(r["seq"]) != expected_seq:
            return {
                "valid": False,
                "total": len(rows),
                "broken_index": idx,
                "broken_seq": r["seq"],
                "reason": f"Sequence gap detected at position {expected_seq} (possible row deletion).",
            }

        if r["prev_hash"] != prev_hash:
            return {
                "valid": False,
                "total": len(rows),
                "broken_index": idx,
                "broken_seq": r["seq"],
                "reason": f"Chain linkage broken at entry #{r['seq']} (prev_hash mismatch).",
            }

        recomputed = compute_entry_hash(
            prev_hash,
            int(r["seq"]),
            r["timestamp"],
            r["actor_email"],
            r["actor_role"],
            r["action"],
            r["target"],
            r["result"],
        )
        if recomputed != r["entry_hash"]:
            return {
                "valid": False,
                "total": len(rows),
                "broken_index": idx,
                "broken_seq": r["seq"],
                "reason": f"Content modified at entry #{r['seq']}: stored SHA-256 fingerprint no longer matches contents.",
            }

        if not crypto.verify_text(r["entry_hash"], r["signature"]):
            return {
                "valid": False,
                "total": len(rows),
                "broken_index": idx,
                "broken_seq": r["seq"],
                "reason": f"Ed25519 signature invalid at entry #{r['seq']}: entry was forged without the signing key.",
            }

        prev_hash = r["entry_hash"]

    return {
        "valid": True,
        "total": len(rows),
        "broken_index": -1,
        "broken_seq": None,
        "reason": f"Log verified. All {len(rows)} entries match their SHA-256 hash chain and Ed25519 signatures.",
    }


def export_audit_backup(conn: sqlite3.Connection, crypto: CryptoManager) -> None:
    """Persist a verified, Ed25519-signed backup snapshot of the audit log for recovery."""
    config.BACKUPS_DIR.mkdir(parents=True, exist_ok=True)
    rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()]
    snapshot = {
        "entries": rows,
        "count": len(rows),
        "head_hash": rows[-1]["entry_hash"] if rows else GENESIS_HASH,
    }
    signed = {
        "snapshot": snapshot,
        "snapshot_signature": crypto.sign_payload(snapshot),
    }
    config.AUDIT_BACKUP_PATH.write_text(json.dumps(signed, indent=2), encoding="utf-8")


def restore_audit_from_backup(conn: sqlite3.Connection, crypto: CryptoManager) -> Dict[str, Any]:
    """Restore the audit log from the Ed25519-signed backup snapshot after a tampering incident."""
    if not config.AUDIT_BACKUP_PATH.exists():
        return {"restored": False, "error": "No signed audit backup snapshot found."}

    data = json.loads(config.AUDIT_BACKUP_PATH.read_text(encoding="utf-8"))
    if not crypto.verify_payload(data["snapshot"], data["snapshot_signature"]):
        return {"restored": False, "error": "Backup snapshot signature verification failed!"}

    entries: List[Dict[str, Any]] = data["snapshot"]["entries"]
    conn.execute("DELETE FROM audit_log")
    for e in entries:
        conn.execute(
            """
            INSERT INTO audit_log
                (seq, timestamp, actor_name, actor_email, actor_role, action, target, result, prev_hash, entry_hash, signature)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                e["seq"],
                e["timestamp"],
                e["actor_name"],
                e["actor_email"],
                e["actor_role"],
                e["action"],
                e["target"],
                e["result"],
                e["prev_hash"],
                e["entry_hash"],
                e["signature"],
            ),
        )
    conn.commit()
    return {"restored": True, "count": len(entries)}
