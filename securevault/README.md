# SecureVault Micro-Finance — End-to-End Information Security Capstone

**Course:** CSC232 — Information Security (Fall-2026), COMSATS University Islamabad  
**Stack:** Python 3.13 · Flask HTTPS (TLS 1.2/1.3) · `cryptography` (AES-256-GCM, HKDF-SHA256, Ed25519, ECDSA P-256) · `argon2-cffi` (Argon2id) · `pyotp` (RFC 6238 TOTP) · SQLite

---

## Project Structure

```text
securevault/
├── app.py                          # Main HTTPS Flask server & RBAC API endpoints
├── config.py                       # Centralized crypto, lockout, session & IDS settings
├── requirements.txt                # Python dependencies
├── security/
│   ├── crypto_manager.py           # KEK/DEK envelope encryption, AES-256-GCM, Ed25519, TLS cert gen
│   ├── auth.py                     # Argon2id hashing, RFC 6238 TOTP MFA, HMAC-SHA256 session tokens
│   ├── rbac.py                     # Hybrid RBAC + Customer Ownership + Append-Only Audit policy
│   └── audit.py                    # SHA-256 hash-chained & Ed25519-signed audit log + signed backups
├── db/
│   └── database.py                 # Encrypted SQLite schema & seed records matching the UI prototype
├── static/
│   └── index.html                  # SecureVault UI (faithful to prototype HTML, wired to live APIs)
├── network_defense/
│   ├── ids_monitor.py              # Sliding-window ARP spoof & port scan detector (5 events / 10s)
│   ├── simulate_attacks.py         # Safe local attack & false-alarm suppression verifier
│   ├── firewall_linux.sh           # Default-deny UFW policy + static gateway ARP script
│   ├── firewall_windows.ps1        # Default-deny Windows Defender Firewall PowerShell policy
│   └── hardening_checklist.md      # 3-machine server & workstation hardening guide
├── phishing_simulation/
│   ├── consent_form.md             # Signed team-only informed consent record
│   ├── phishing_email_template.html# Controlled internal mock email (annotated red flags)
│   ├── landing_page.html           # Zero-capture local awareness debrief page
│   └── exercise_results.json       # Structured exercise metrics & countermeasures
├── scripts/
│   ├── crypto_demo.py              # Keygen, AES-GCM, Ed25519, raw DB check & hardware benchmarks
│   ├── totp_helper.py              # CLI authenticator printing live 6-digit TOTP codes & URIs
│   └── verify_all.py               # Automated 10-point security & adverse-condition test suite
└── docs/
    ├── design_note.md              # 2–4 page Security Architecture Design Note
    ├── threat_and_mitigation.md    # Top 3 threats, likelihood/impact, mitigations & accepted risks
    ├── phishing_exercise_report.md # Complete consented phishing-awareness exercise report
    └── presentation.html           # Interactive 8-slide presentation deck
```

---

## Quick Start

### 1. Activate Virtual Environment (already set up in `.venv`)
```powershell
cd "d:\IS lab terminal\securevault"
.\.venv\Scripts\Activate.ps1
```

### 2. Run the HTTPS Web Application (TLS 1.2/1.3)
```powershell
python app.py
```
Open **`https://127.0.0.1:8443`** in Chrome/Edge (accept the local self-signed ECDSA P-256 certificate once).  
*(Optional plain-HTTP debug mode: `python app.py --http` on `http://127.0.0.1:5000`.)*

### 3. Demo Accounts & MFA
All 4 stakeholder accounts use demo password **`vault2026`** and real **RFC 6238 TOTP** 6-digit codes:

| Role | Name | Email |
|---|---|---|
| **Loan officer** | Imran Raza | `imran@securevault.pk` |
| **Auditor** | Sana Malik | `sana@securevault.pk` |
| **Customer** | Ayesha Khan | `ayesha.khan@mail.pk` |
| **IT operations** | Bilal Ahmed | `bilal@securevault.pk` |

- On Step 2 of sign-in, the live rotating 6-digit TOTP code appears in the **Demo Authenticator** box (for classroom demo convenience; disable in production via `SECUREVAULT_DEMO_MFA=0`).
- You can also inspect live codes and `otpauth://` URIs from the terminal:
  ```powershell
  python scripts/totp_helper.py
  ```

---

## Verification & Live Demonstration Commands

```powershell
# 1. End-to-end cryptography proof (KEK/DEK, AES-256-GCM AAD anti-swap, Ed25519, SQLite PII check & benchmarks)
python scripts/crypto_demo.py

# 2. Network IDS threshold proof (3 stray ARP suppressed, 6/10s ARP spoof blocked, 40-port scan detected)
python network_defense/simulate_attacks.py

# 3. Full 10-test automated security & adverse-condition suite (lockout, modified cookie, RBAC, DB tampering)
python scripts/verify_all.py

# 4. Preview Windows default-deny firewall rules (safe dry-run)
powershell -ExecutionPolicy Bypass -File network_defense/firewall_windows.ps1
```

---

## Live Demonstration Walkthrough (Grading Checklist)
1. **Brute-Force Lockout (Task 1):** Enter wrong password 3 times for Imran → server locks account for 30 s (HTTP 429) and alerts IT Operations.
2. **Argon2id + RFC 6238 TOTP MFA (Task 1):** Sign in as **Loan officer** (`vault2026` + live 6-digit TOTP).
3. **RBAC Enforcement (Task 4):** Notice the sidebar only shows pages permitted for the signed-in role (`Applications` and `Customer records` for Loan Officer). Manually navigate to `#audit` in the address bar (or call `/api/audit`) → server returns HTTP 403, displays the access-denied screen, and records `ACCESS DENIED` in the audit chain.
4. **Encryption at Rest + Logged View (Task 2):** Open **Customer records** → click **Open record** on Ayesha Khan → AES-256-GCM decrypts CNIC & income with verified 96-bit nonce and logs `VIEW RECORD`.
5. **Signed Decisions + Risk-Based Usability (Task 3):** Approve a Low-risk loan in 1 click (Ed25519 signed); attempt to approve High-risk `A-1042` → confirmation modal gates approval before Ed25519 signing.
6. **Tamper Detection & Recovery (Task 3 — Adverse Condition):** Sign in as **Auditor** → **Verify log integrity** (green) → **Simulate tampering** (corrupts entry #2 in SQLite) → **Verify log integrity** (catches exact broken row in red) → **Restore signed backup** → verify intact again.
7. **Customer Isolation (Task 4):** Sign in as **Customer** (Ayesha Khan) → sees only her own loan & masked CNIC.
8. **Network Defence, Phishing & Threats (Tasks 5–7):** Sign in as **IT operations** → inspect firewall rules & live ARP scan → click **Simulate ARP spoof (6/10s)** to watch threshold auto-blocking → review **Phishing exercise** and **Threats**.
