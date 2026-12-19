# SecureVault Micro-Finance — Server & Workstation Hardening Checklist

Applies to the 3-machine office network:
- **Machine 1 (`10.0.0.10`)**: Application & Database Server
- **Machine 2 (`10.0.0.11`)**: Loan Officer Workstation
- **Machine 3 (`10.0.0.12`)**: IT Operations & Audit Workstation

## 1. Server Hardening (`10.0.0.10`)
1. **Default-Deny Firewall**: Only TCP `443/8443` (from `10.0.0.0/24`) and SSH `22` (from `10.0.0.12` only) permitted inbound. Database port `5432` bound strictly to `127.0.0.1`.
2. **SSH Hardening (`/etc/ssh/sshd_config`)**:
   - `PermitRootLogin no`
   - `PasswordAuthentication no` (Ed25519 SSH keys only)
   - `AllowUsers itadmin@10.0.0.12`
   - `MaxAuthTries 3`
3. **Least-Privilege Service Account**: Run the Flask HTTPS service as a dedicated non-root user (`securevault`) with `0600` permissions on `keys/master.key`, `keys/dek.enc`, `keys/signing_private.pem`, and `certs/server.key`.
4. **TLS Configuration**: Enforce TLS 1.2+ (`TLSVersion.TLSv1_2` minimum), disable plaintext HTTP, enable HSTS and strict CSP/X-Frame-Options headers.
5. **Static ARP Entry**: Pin the gateway (`10.0.0.1`) MAC address on the server to prevent silent MITM redirection even before IDS auto-blocking triggers.
6. **Automatic Security Updates**: Enable unattended security patches (`unattended-upgrades` on Linux / Windows Update for Business).

## 2. Workstation Hardening (`10.0.0.11`, `10.0.0.12`)
1. **Non-Admin Daily Accounts**: Staff operate as standard users without local administrator privileges (prevents drive-by malware persistence).
2. **Full-Disk Encryption**: BitLocker (Windows) or LUKS2 (Linux) enabled on workstations and server volumes.
3. **Endpoint Protection & Auto-Lock**: Built-in EDR/Defender real-time protection enabled; 5-minute idle screen lock.
4. **Browser Hardening**: Trust only the internal SecureVault CA certificate (pinning), disable password auto-save for staff portals, block macro execution in Office suites.
5. **Email Client Protection**: External sender warning banners + one-click "Report Phishing" button forwarding headers to IT operations (`10.0.0.12`).

## 3. Intrusion Detection Threshold Policy
- **Threshold**: `5 repeated suspicious events within 10 seconds` (`config.IDS_EVENT_THRESHOLD = 5`, `IDS_WINDOW_SECONDS = 10`).
- **Rationale (Detection vs. False Alarms)**: A single duplicate ARP reply can occur legitimately after a router reboot or NIC failover. Requiring 5 spoofed replies within 10 seconds eliminates single-packet false alarms while still catching active ARP spoofing tools (which typically transmit 1–2 forged packets per second) within 2.5–5 seconds.
