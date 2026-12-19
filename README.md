# SecureVault Micro-Finance — CSC232 Information Security Capstone

End-to-end security architecture, working HTTPS web application, network intrusion detection, phishing-awareness exercise kit, and written deliverables for **CSC232 — Information Security (Fall-2026)**, COMSATS University Islamabad.

## Repository Contents

- **`securevault/`** — Complete working HTTPS application, cryptographic layer, RBAC backend, network defence suite, scripts, and deliverables (see [`securevault/README.md`](securevault/README.md)).
- **`Terminal Lab Project.pdf`** — Original course project specification and grading rubric.
- **`SecureVault Micro-Finance UI prototype.html`** — Reference UI prototype used to design the live frontend.

## Key Security Controls

- **Authentication & MFA:** Salted **Argon2id** (`t=3, 64 MiB, p=2`) + **RFC 6238 TOTP** 6-digit codes + 3-attempt / 30 s brute-force lockout.
- **Data Protection:** Envelope encryption (`256-bit KEK -> wrapped DEK -> HKDF-SHA256 subkeys`), field-level **AES-256-GCM** with record-bound AAD for customer PII at rest, and **TLS 1.2/1.3** (`ECDSA P-256`) with HSTS/CSP in transit.
- **Integrity & Sessions:** **Ed25519** digital signatures on loan decisions, **SHA-256 hash-chained + Ed25519-signed** audit log with signed backup recovery, and **HMAC-SHA256** signed `HttpOnly` / `SameSite=Strict` session cookies.
- **Access Control:** Server-side Hybrid **RBAC + Ownership + Append-Only Audit** enforcement across Loan Officers, Auditors, Customers, and IT Operations.
- **Network Defence:** Default-deny Linux (`ufw`) & Windows Defender Firewall policies + sliding-window **ARP spoofing & port-scan IDS** (`5 events / 10 s` threshold).

## Quick Start

```powershell
cd securevault
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Run automated security & adverse-condition verification suite (10/10 checks)
python scripts/verify_all.py

# Start HTTPS server on https://127.0.0.1:8443
python app.py
```

> **Security Note:** Private keys (`keys/`), TLS certificates (`certs/`), and runtime databases (`data/`) are intentionally excluded via `.gitignore` and generated automatically on first run.

## Deliverables

- [Security Architecture Design Note](securevault/docs/design_note.md)
- [Threat & Mitigation Table](securevault/docs/threat_and_mitigation.md)
- [Phishing Exercise Report](securevault/docs/phishing_exercise_report.md)
- [Interactive Presentation Deck (`presentation.html`)](securevault/docs/presentation.html)
