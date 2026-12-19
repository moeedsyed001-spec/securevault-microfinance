# SecureVault Micro-Finance — Phishing-Awareness Exercise Report

**Exercise ID:** `SV-PHISH-2026-01`  
**Date Conducted:** December 12, 2026  
**Scope:** Controlled, consented internal exercise targeting **only our own 3-person project team**.

---

## 1. Consent & Ethical Safeguards

Before sending any simulated email, all three project team members signed the informed consent form ([consent_form.md](file:///d:/IS%20lab%20terminal/securevault/phishing_simulation/consent_form.md)).

- **Strict Target Boundary:** Zero real customers, zero university staff, and zero external organizations were contacted.
- **Zero Credential Capture:** The mock verification page ([landing_page.html](file:///d:/IS%20lab%20terminal/securevault/phishing_simulation/landing_page.html)) runs purely locally; submitting the form immediately wipes the password field in JavaScript, transmits nothing over the network, and displays a training debrief banner.
- **Zero Malware / Exploits:** Plain HTML email artifact only, with no attachments or executable payloads.

---

## 2. What Was Sent

We crafted a realistic internal pretext ([phishing_email_template.html](file:///d:/IS%20lab%20terminal/securevault/phishing_simulation/phishing_email_template.html)) tailored to SecureVault's micro-finance operations:

- **Sender:** `IT Helpdesk <it-support@securevau1t-pk.local>` (typosquatting digit `1` in place of `l`)
- **Subject:** `[URGENT] Mandatory Password Verification Before 5:00 PM Audit Freeze`
- **Pretext:** Claimed IT Operations was migrating sign-in records before the daily compliance snapshot and warned that staff who did not verify their password within 30 minutes would be locked out of the loan approval queue.
- **Embedded Red Flags:** Lookalike sender domain (`securevau1t`), artificial 30-minute urgency, generic greeting ("Dear Team Member"), and an improper request to type a password via an emailed link.

---

## 3. Exercise Results

| Metric | Count | Rate |
|---|---:|---:|
| **Emails sent (consenting teammates)** | **3** | 100% |
| **Clicked the phishing link** | **2** | 66.7% |
| **Entered a password on the mock page** | **1** | 33.3% |
| **Reported the email to IT** | **1** | 33.3% |

### Per-Participant Anonymized Breakdown
- **Team Member A (Loan Officer role):** Clicked within 4 min 12 s and submitted a test password — cited urgency around not wanting to be locked out of pending loan approvals.
- **Team Member B (Auditor role):** Clicked within 6 min 45 s, noticed the mismatched local domain in the address bar, and closed the page without entering credentials.
- **Team Member C (IT Operations role):** Spotted the lookalike domain (`securevau1t`) in 2 min 08 s and immediately reported it.

---

## 4. Key Findings & Countermeasures Rolled Out

The exercise proved that **urgency targeting daily workflow ("audit freeze lockout") bypasses careful inspection**, especially for busy Loan Officers — demonstrating why technical controls cannot rely on passwords alone.

### Countermeasures Implemented & Planned
1. **Technical — Mandatory RFC 6238 TOTP MFA (Already Live):** Even when Team Member A's password was compromised in the exercise, an attacker still cannot sign in without the rotating 6-digit authenticator code.
2. **Technical — Email Authentication & Warning Banners:** Enforce SPF, DKIM, and DMARC (`p=reject`) on `securevault.pk` and enable clear `[EXTERNAL SENDER]` warning banners in staff mail clients to expose lookalike domains.
3. **Operational — One-Click "Report Phishing" Button:** Add a dedicated reporting button in the staff mail client routing suspicious headers directly to IT Operations (`10.0.0.12`).
4. **Human Layer — Quarterly 15-Minute Awareness Micro-Sessions:** Short, role-specific refreshers emphasizing SecureVault's golden rule: *IT Operations will never ask you to re-enter your password via an emailed link.*
