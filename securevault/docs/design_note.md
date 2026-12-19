# SecureVault Micro-Finance — Security Architecture Design Note

**Course:** CSC232 — Information Security (Fall-2026), COMSATS University Islamabad  
**Scope:** End-to-end security design for SecureVault Micro-Finance (500 customers, 3-machine internal office network: `10.0.0.10` App/DB Server, `10.0.0.11` Loan Officer Workstation, `10.0.0.12` IT & Audit Workstation).

---

## 1. Executive Summary & Stakeholder Alignment

SecureVault Micro-Finance must balance four competing stakeholder priorities on modest hardware with a lean IT team:

| Stakeholder | Core Need | Primary Controls Implemented |
|---|---|---|
| **Loan Officers** | Fast, convenient access to records & rapid loan decisions | 30-min signed sessions, 1-click approval for Low/Medium risk, confirmation modal only for High-risk approvals |
| **Customers** | Confidentiality of CNIC, income & repayment history; account takeover protection | Field-level AES-256-GCM encryption at rest, TLS 1.2/1.3 in transit, RFC 6238 TOTP MFA, strict ownership isolation |
| **Compliance / Audit** | Complete, tamper-evident trail of every decision & PII access | Append-only SHA-256 hash-chained + Ed25519-signed audit log, Ed25519 signed decisions, verifiable without decrypting customer PII |
| **IT Operations** | Availability & resilience against credential theft, interception, and tampering without heavy maintenance | Default-deny firewall (`ufw`/Defender), sliding-window ARP/port-scan IDS (`5 / 10 s`), self-contained SQLite + Python stack |

---

## 2. Security Design Decisions & Alternatives Rejected

### 2.1 Authentication & Credential Security (Task 1)
- **Chosen Approach:**
  - **Password storage:** Salted **Argon2id** (`time_cost=3`, `memory_cost=65536` / 64 MiB, `parallelism=2`, 16-byte random salt per user).
  - **Multi-Factor Authentication:** Mandatory **RFC 6238 TOTP** (6-digit code, 30-second interval, ±1 step skew window) for both staff and customers; TOTP shared secrets are encrypted at rest with AES-256-GCM.
  - **Brute-force protection:** 3 consecutive wrong passwords trigger a 30-second server-side lockout, an audit log entry, and an IT security alert.
- **Alternatives Considered & Rejected:**
  - *Plain SHA-256 / Salted SHA-256:* Rejected because unsalted or fast hashes can be cracked at billions of guesses/second on consumer GPUs if the database leaks.
  - *PBKDF2-SHA256 / bcrypt:* PBKDF2 lacks memory hardness (vulnerable to GPU/ASIC acceleration); bcrypt has a 72-byte password truncation limit and lower memory cost (4 KiB). Argon2id is the current OWASP/PHC standard resisting both GPU parallelism and side-channel attacks.
  - *SMS OTP:* Rejected due to SIM-swapping risks, telecom delivery fees, and external dependency for a seed-stage startup. TOTP works offline on any authenticator app at zero recurring cost.
- **Stakeholder & Trade-off:** Serves **Customers** and **IT Operations** by stopping credential-stuffing and phished-password reuse; accepts modest login friction (~10 seconds once per 30-minute session) for **Loan Officers**.

### 2.2 Data Protection: At Rest vs. In Transit (Task 2)
- **Chosen Approach:**
  - **At rest (customer PII & TOTP secrets):** Field-level **AES-256-GCM** (authenticated symmetric encryption) with unique 96-bit random nonces and record-bound **Associated Data (`AAD`)** (e.g., `app:A-1041:national_id`) so ciphertext cannot be altered or swapped between rows.
  - **Key Management (Envelope Hierarchy):** A 256-bit Master Key Encryption Key (`keys/master.key`, `0600`) wraps a 256-bit Data Encryption Key (`keys/dek.enc`). **HKDF-SHA256** derives three cryptographically isolated subkeys from the DEK: `pii_key`, `mfa_key`, and `session_key`.
  - **In transit:** **HTTPS (TLS 1.2/1.3)** using an X.509 v3 **ECDSA P-256** certificate with SANs (`localhost`, `127.0.0.1`, `10.0.0.10`), backed by `Strict-Transport-Security`, `Content-Security-Policy`, and `X-Frame-Options: DENY`.
- **Why One Algorithm Was Not Used Everywhere:**
  - **Password hashing** must be *one-way* and *deliberately slow/memory-hard* (Argon2id) so stolen hashes cannot be reversed or brute-forced.
  - **Stored records** must be *reversible* (decryptable on demand) and *fast* with built-in integrity (AES-256-GCM). Using Argon2id on PII would destroy recoverability; using AES on passwords would allow anyone who steals the key to recover all staff passwords.
  - **Data in transit** requires *ephemeral key exchange, forward secrecy, and server authentication* across an untrusted LAN (TLS 1.2/1.3 combining ECDHE + ECDSA + AEAD).
- **Alternatives Considered & Rejected:**
  - *Full-database encryption only (SQLCipher/TDE):* Rejected as sole control because any SQL query or backup dump exposes all columns in plaintext, and auditors could not inspect metadata without exposing raw CNICs. Field-level encryption keeps `national_id`, `monthly_income`, and `repayment_history` encrypted until an authorized Loan Officer explicitly opens a record (which is logged).
  - *AES-256-CBC without MAC:* Rejected due to padding-oracle vulnerabilities and lack of ciphertext authentication.

### 2.3 Symmetric vs. Asymmetric Cryptography Mapping
| Use Case | Category | Algorithm & Size | Justification |
|---|---|---|---|
| Customer PII & TOTP secrets at rest | Symmetric AEAD | AES-256-GCM (256-bit key, 96-bit nonce, 128-bit tag) | High speed (`3.8 µs`/op), authenticated confidentiality, AAD prevents cross-row ciphertext swapping |
| Session cookie signing | Symmetric MAC | HMAC-SHA256 (256-bit HKDF key) | Server both creates and verifies its own cookies; symmetric MAC is fast, simple, and immune to public-key misuse |
| Loan decision & audit log signing | Asymmetric Signature | Ed25519 (256-bit Edwards curve) | Provides non-repudiation and allows independent verification by Auditors/regulators using only the public key (`signing_public.pem`), without holding the private signing key |
| HTTPS server identity & handshake | Asymmetric + Symmetric | ECDSA P-256 cert + ECDHE + TLS AEAD | Establishes server authenticity and forward-secret encrypted channel over the office LAN |

### 2.4 Integrity & Session Security (Task 3)
- **Chosen Approach:**
  - **Loan decisions:** Canonical JSON `{application_id, decision, officer_email, amount, decided_at}` signed with **Ed25519**.
  - **Audit log:** Every login, failure, lockout, PII view, loan decision, access denial, firewall edit, and IDS alert appends a row linked by `entry_hash = SHA-256(prev_hash || seq || timestamp || actor_email || actor_role || action || target || result)` AND signed with **Ed25519**. An Ed25519-signed backup snapshot (`data/backups/audit_backup.json`) enables recovery after tampering.
  - **Sessions:** HMAC-SHA256 signed cookies (`HttpOnly`, `Secure`, `SameSite=Strict`) backed by a server-side SQLite revocation table. Pre-MFA tokens are single-use and rotated into a fresh 256-bit session ID upon MFA completion (blocking session fixation).
- **Tampering Detection vs. Preventing Unauthorized Access (Why Both Are Needed):**
  - *Access prevention* (RBAC, TLS, firewall, Argon2id + MFA) stops unauthorized actors from reaching data through normal application paths, but it **cannot** stop a compromised DBA, malicious insider with OS disk access, or zero-day RCE from editing `securevault.db` directly.
  - *Tampering detection* (SHA-256 hash chain + Ed25519 signatures + AES-GCM tags + HMAC session tags) cannot stop someone from flipping bytes on disk or in a cookie, but it guarantees any unauthorized modification is **immediately caught** down to the exact row and rejected before corrupting compliance reporting.

### 2.5 Access Control Model (Task 4)
- **Chosen Approach:** **Hybrid RBAC + Resource Ownership (ABAC-lite) + Mandatory Append-Only Audit Rule**.
  - **RBAC** maps the four roles (`officer`, `auditor`, `customer`, `it`) strictly to least-privilege server-side route decorators (`@require_auth`).
  - **Ownership check** (`is_owner(session.email, row.customer_email)`) ensures Customers can view only their own loan record (preventing IDOR).
  - **Append-only audit invariant (MAC-like):** No role — not even IT Operations or Auditor — has update/delete privileges on `audit_log`.
- **Alternatives Considered & Rejected:**
  - *Pure DAC (Discretionary Access Control):* Rejected because staff could accidentally share customer records with peers, violating regulatory least privilege.
  - *Full MAC (Bell-LaPadula / SELinux MLS):* Rejected as disproportionately complex to maintain for a 3-machine, handful-of-staff startup (violating IT Operations' low-maintenance requirement).

### 2.6 Network & Endpoint Defence (Task 5)
- **Chosen Approach:**
  - Default-deny firewall rules (`network_defense/firewall_linux.sh` and `firewall_windows.ps1`): allow HTTPS (`443/8443`) from `10.0.0.0/24`, SSH (`22`) strictly from IT workstation `10.0.0.12`, DB (`5432`) loopback-only, deny HTTP (`80`) and all other inbound traffic.
  - Static ARP gateway pinning + host hardening checklist (`network_defense/hardening_checklist.md`).
  - Sliding-window **IDSMonitor** (`network_defense/ids_monitor.py`) detecting **ARP spoofing** (gateway MAC mismatch) and **TCP port scanning** (20+ distinct ports / 10 s), plus live `arp -a` duplicate-MAC scanning.

---

## 3. Explicit Evaluation of Constraints & Trade-Offs

### 3.1 Security vs. Usability
Loan officers need rapid loan turnaround. Requiring TOTP re-entry on every single approval would destroy productivity; removing MFA would expose customer records to phished passwords.
- **Line Drawn:** Strong authentication (**Argon2id + TOTP**) once per 30-minute session; **1-click approval** for Low- and Medium-risk loans; an explicit **step-up confirmation modal** only when approving **High-risk** applications (e.g., `A-1042`, PKR 150,000 against PKR 70,000 income).

### 3.2 Confidentiality vs. Auditability
Encrypting entire database rows opaquely would blind compliance auditors; leaving PII unencrypted would violate customer privacy.
- **Line Drawn:** Sensitive PII (`national_id`, `monthly_income`, `repayment_history`) is encrypted per-field with AES-256-GCM and restricted strictly to Loan Officers (with every open logged) and the owning Customer. Meanwhile, **audit metadata and Ed25519 decision payloads** (`application_id`, `decision`, `amount`, `officer_email`, `timestamp`, hash chain) remain readable and cryptographically verifiable by the Auditor **without ever exposing raw customer CNICs or incomes**.

### 3.3 Performance vs. Strength of Cryptography (Measured Benchmarks)
Executed directly on the project's Windows host hardware (`scripts/crypto_demo.py`):

| Primitive | Configuration | Measured Latency | Throughput | Justification |
|---|---|---|---|---|
| **Argon2id** | `t=3, m=64 MiB, p=2` | **107.0 ms** hash / **105.7 ms** verify | ~9.4 logins/s/core | Imperceptible at login for 500 customers (~100 ms), yet resists GPU cracking |
| **AES-256-GCM** | 256-bit key, 96-bit nonce | **3.8 µs** (enc + dec) | **265,957 ops/s** | Negligible overhead; safe to encrypt every PII field individually |
| **Ed25519** | 256-bit Edwards curve | **234.9 µs** (sign + verify) | **4,256 ops/s** | Instant decision signing & audit verification; much faster & smaller than RSA-4096 |

### 3.4 Detection vs. False Alarms
An IDS alerting on a single anomalous packet floods IT Operations with false positives from router reboots or normal ARP cache refreshes; setting the bar too high lets attackers complete MITM interception.
- **Threshold Chosen:** **5 repeated spoofed ARP events within 10 seconds** (and 20 distinct ports / 10 s for port scans). Verified in `network_defense/simulate_attacks.py`: 3 stray packets are cleanly suppressed, while a 6-packet ARP spoof burst is caught and auto-blocked within 2.5 seconds.

### 3.5 Realism vs. Safety in the Phishing Exercise
The mock email (`phishing_simulation/phishing_email_template.html`) uses realistic micro-finance context (end-of-day audit freeze + lookalike domain `securevau1t-pk.local`) to yield genuine behavioral data, while enforcing strict ethics: written consent from our 3 team members only, zero outside targets, and a local landing page (`landing_page.html`) that immediately wipes input and never stores or transmits any password.

### 3.6 Resilience Under Adverse Conditions
Two adverse conditions are simulated live and handled gracefully without service downtime (verified in `scripts/verify_all.py`):
1. **Modified Session Cookie:** An attacker alters the `sv_session` cookie payload. HMAC-SHA256 verification fails immediately -> HTTP `401 SESSION_TAMPERED`, cookie cleared, `SESSION TAMPERING` written to audit log & IT alerts, while legitimate users continue uninterrupted.
2. **Direct Database Audit Tampering:** An attacker edits row #2 directly in `securevault.db`. Verification detects the broken SHA-256 hash & Ed25519 signature at exact entry `#2`, highlights it in red, and restores cleanly from the Ed25519-signed backup snapshot.

---

## 4. Deliberate Non-Goals & Accepted Risks (This Iteration)

1. **Volumetric DDoS Protection:** Defending against multi-gigabit DDoS requires upstream cloud scrubbing / BGP Anycast (costly and disproportionate for an internal 3-machine office portal serving 500 customers). *Accepted for seed stage; revisit when exposing a public mobile API.*
2. **Hardware Security Modules (HSM) & Physical Chassis Tamper Protection:** Master KEK (`master.key`) is protected via OS filesystem permissions (`0600`) and full-disk encryption rather than a dedicated FIPS 140-3 HSM. *Accepted due to seed-stage budget; envelope encryption (`KEK -> DEK`) ensures seamless future migration to Cloud KMS/HSM without re-encrypting customer data.*
3. **Zero-Day OS / Kernel Exploits:** Mitigated operationally via timely security updates and non-admin workstations rather than custom kernel sandboxing.
