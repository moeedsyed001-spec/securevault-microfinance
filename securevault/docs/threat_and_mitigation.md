# SecureVault Micro-Finance — Threat & Mitigation Table

**Course:** CSC232 — Information Security (Fall-2026)  
**System:** SecureVault Micro-Finance (Internal Web Application + 3-Machine Office Network)

---

## Top Three Threats Specific to Our Design

| # | Threat Scenario | Target Stakeholder / Asset | Likelihood | Impact | Concrete Mitigations Implemented | Verification / Residual Risk |
|---|---|---|---|---|---|---|
| **1** | **Stolen Staff Credentials via Phishing or Brute Force** — An attacker tricks a loan officer into entering their password on a lookalike login page (validated by our phishing test where 1/3 entered a password) or attempts automated password guessing. | Loan Officer accounts, Customer PII (CNIC, income), Loan approval authority | **High** | **High** | 1. **RFC 6238 TOTP MFA** required for every login — a stolen password alone cannot access the portal.<br>2. **Argon2id** (`64 MiB`, `t=3`) renders offline cracking infeasible.<br>3. **3-attempt / 30 s account lockout** + IT security alert stops online brute force.<br>4. **Quarterly 15-min phishing training** + mail-client "Report Phishing" button + SPF/DKIM/DMARC. | Verified in `verify_all.py` (Tests 02–03) & `phishing_exercise_report.md`. *Residual risk:* Real-time adversary-in-the-middle (AiTM) phishing proxy capturing live TOTP; future upgrade path is FIDO2/WebAuthn hardware keys. |
| **2** | **Network Interception & Lateral Movement on Office LAN** — A compromised workstation or rogue device plugged into the 3-machine office LAN performs ARP spoofing or packet sniffing to intercept session cookies, passwords, or database traffic. | Data in transit, Session cookies, Database server (`10.0.0.10`) | **Medium** | **High** | 1. **HTTPS (TLS 1.2/1.3)** with ECDSA P-256 cert & HSTS encrypts all web traffic end to end.<br>2. **HttpOnly + Secure + SameSite=Strict** HMAC-SHA256 signed cookies reject any modified token.<br>3. **Default-deny firewall** (`ufw` / Windows Defender) allows only HTTPS from `10.0.0.0/24`, SSH from `10.0.0.12`, and loops DB (`5432`) locally.<br>4. **Static gateway ARP + IDSMonitor (`5/10s` threshold)** detects & auto-blocks ARP spoofing and port scans. | Verified in `simulate_attacks.py` and `verify_all.py` (Tests 04 & 10). *Residual risk:* Compromised endpoint malware capturing data inside the browser before TLS encryption; reduced via non-admin workstation accounts & EDR. |
| **3** | **Tampering with Loan Decisions or Compliance Audit Logs** — A malicious insider or attacker with direct disk/SQLite access alters a rejected loan to Approved, increases a loan amount, or deletes incriminating PII-access entries from the audit trail. | Regulatory compliance trail, Financial integrity of loan portfolio | **Medium** | **High** | 1. **Ed25519 digital signatures** on every loan decision payload (`application_id, decision, amount, officer_email, timestamp`).<br>2. **SHA-256 hash-chained + Ed25519-signed `audit_log`** — altering or deleting any row breaks both chain linkage and signature.<br>3. **Append-only access control** — zero edit/delete rights for any role (including IT & Auditor).<br>4. **Ed25519-signed backup snapshot** (`audit_backup.json`) enables verified recovery. | Verified in `crypto_demo.py` and `verify_all.py` (Test 09). *Residual risk:* An attacker who compromises both SQLite *and* `keys/signing_private.pem` on the server could re-sign entries; mitigated by `0600` key permissions and planned off-box WORM log forwarding. |

---

## Deliberately Accepted Risks (Out of Scope for Seed Iteration)

| Threat | Why Not Defended in v1 | Revisit Trigger |
|---|---|---|
| **Volumetric Distributed Denial-of-Service (DDoS)** | Application is an internal 3-machine LAN portal for 500 customers; upstream scrubbing costs exceed current risk exposure. | Launch of public internet-facing customer mobile API. |
| **Physical Server Theft / Cold-Boot Attack** | Mitigated at baseline via locked office room + full-disk encryption (BitLocker/LUKS); dedicated FIPS HSM hardware is cost-prohibitive at seed stage. | Series-A scaling (>5,000 customers) -> migrate KEK to Cloud KMS / HSM. |
